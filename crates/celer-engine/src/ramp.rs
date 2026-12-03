use crate::CelerEngine;
use celer_core::{
    ArrivalDistribution, CelerError, EXIT_OK, LiveControl, LoadEngine, LoadModel, NoopMetricsSink,
    REPORT_SCHEMA_VERSION, RunConfig, ScenarioPlan, ThresholdRule,
};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Configuration for `celer ramp` capacity discovery.
#[derive(Debug, Clone)]
pub struct RampOptions {
    pub start_rps: f64,
    pub step_rps: f64,
    pub factor: Option<f64>,
    pub step_duration: Duration,
    pub max_rps: f64,
    pub refine: bool,
    pub max_refine_steps: usize,
}

impl Default for RampOptions {
    fn default() -> Self {
        Self {
            start_rps: 50.0,
            step_rps: 50.0,
            factor: None,
            step_duration: Duration::from_secs(10),
            max_rps: 10_000.0,
            refine: false,
            max_refine_steps: 4,
        }
    }
}

/// Metrics captured for a single ramp step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RampStepResult {
    pub step_index: usize,
    pub phase: String,
    pub target_rps: f64,
    pub achieved_rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub error_rate: f64,
    pub generator_saturated: bool,
    pub passed: bool,
    pub failure_reason: Option<String>,
}

/// Final capacity discovery report produced by `celer ramp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RampReport {
    pub schema_version: u32,
    pub target: String,
    pub max_sustainable_rps: f64,
    pub breaking_point_rps: Option<f64>,
    pub refined: bool,
    pub steps: Vec<RampStepResult>,
    pub exit_code: i32,
}

/// Executes automated capacity auto-ramp with optional binary-search refinement (`--refine`)
/// (see ADR 0007).
pub async fn run_capacity_ramp(
    base_config: &RunConfig,
    plan: &ScenarioPlan,
    opts: &RampOptions,
    cancel: CancellationToken,
) -> Result<RampReport, CelerError> {
    if opts.start_rps <= 0.0 || opts.max_rps < opts.start_rps {
        return Err(CelerError::InvalidConfig(format!(
            "invalid ramp bounds: start={} max={}",
            opts.start_rps, opts.max_rps
        )));
    }
    if let Some(max_r) = base_config.guardrails.max_rate
        && opts.max_rps > max_r
    {
        return Err(CelerError::GuardrailViolation(format!(
            "ramp --max-rps {} exceeds max_rate guardrail {max_r}",
            opts.max_rps
        )));
    }

    let mut thresholds = base_config.thresholds.clone();
    if thresholds.is_empty() {
        // Spec default SLO gates when none specified: error_rate > 0.01 or p99 > 500ms
        thresholds.push(ThresholdRule::parse("error_rate > 0.01")?);
        thresholds.push(ThresholdRule::parse("p99 > 500ms")?);
    }

    let engine = CelerEngine::new();
    let sink = NoopMetricsSink;
    let mut steps = Vec::new();
    let mut last_passing: Option<f64> = None;
    let mut first_failing: Option<f64> = None;

    let mut current_rps = opts.start_rps;
    let mut step_idx = 0usize;

    while current_rps <= opts.max_rps + 1e-6 && !cancel.is_cancelled() {
        step_idx += 1;
        let res = execute_ramp_step(
            &engine,
            base_config,
            plan,
            &thresholds,
            step_idx,
            "discover",
            current_rps,
            opts.step_duration,
            &sink,
            cancel.clone(),
        )
        .await?;

        let passed = res.passed;
        steps.push(res);

        if passed {
            last_passing = Some(current_rps);
            let next = if let Some(f) = opts.factor {
                current_rps * f.max(1.1)
            } else {
                current_rps + opts.step_rps.max(1.0)
            };
            if (next - current_rps).abs() < 1e-6 {
                break;
            }
            current_rps = next;
        } else {
            first_failing = Some(current_rps);
            break;
        }
    }

    // Binary-search refinement between `last_passing` and `first_failing` within ~5%.
    let mut refined = false;
    if opts.refine
        && let (Some(mut lo), Some(mut hi)) = (last_passing, first_failing)
    {
        refined = true;
        for _ in 0..opts.max_refine_steps {
            if cancel.is_cancelled() || ((hi - lo) / hi.max(1.0)) <= 0.05 {
                break;
            }
            let mid = ((lo + hi) * 0.5).round().max(1.0);
            if (mid - lo).abs() < 1.0 || (hi - mid).abs() < 1.0 {
                break;
            }
            step_idx += 1;
            let res = execute_ramp_step(
                &engine,
                base_config,
                plan,
                &thresholds,
                step_idx,
                "refine",
                mid,
                opts.step_duration,
                &sink,
                cancel.clone(),
            )
            .await?;

            let passed = res.passed;
            steps.push(res);
            if passed {
                lo = mid;
                last_passing = Some(mid);
            } else {
                hi = mid;
                first_failing = Some(mid);
            }
        }
    }

    let target = plan
        .scenarios
        .first()
        .and_then(|s| s.steps.first())
        .map(|st| celer_core::redact_url(&st.url, base_config.redact_secrets))
        .unwrap_or_else(|| plan.name.clone());

    let exit_code = if cancel.is_cancelled() {
        celer_core::EXIT_INTERRUPTED
    } else if last_passing.is_none() && !steps.is_empty() {
        celer_core::EXIT_GATE_FAILED
    } else {
        EXIT_OK
    };

    Ok(RampReport {
        schema_version: REPORT_SCHEMA_VERSION,
        target,
        max_sustainable_rps: last_passing.unwrap_or(0.0),
        breaking_point_rps: first_failing,
        refined,
        steps,
        exit_code,
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_ramp_step(
    engine: &CelerEngine,
    base_config: &RunConfig,
    plan: &ScenarioPlan,
    thresholds: &[ThresholdRule],
    step_index: usize,
    phase: &str,
    target_rps: f64,
    step_duration: Duration,
    sink: &NoopMetricsSink,
    cancel: CancellationToken,
) -> Result<RampStepResult, CelerError> {
    let mut step_cfg = base_config.clone();
    step_cfg.duration = Some(step_duration);
    step_cfg.max_requests = None;
    step_cfg.thresholds = thresholds.to_vec();
    step_cfg.load_model = LoadModel::OpenLoop {
        rate_rps: target_rps,
        distribution: ArrivalDistribution::Uniform,
        max_in_flight: ((target_rps as usize).max(32) * 2).min(4096),
    };

    let control = LiveControl::new(target_rps, 32);
    let report = engine.run(&step_cfg, plan, sink, &control, cancel).await?;

    let primary = report
        .latency
        .co_corrected
        .as_ref()
        .unwrap_or(&report.latency.raw);

    let failed_rule = report
        .verdict
        .threshold_results
        .iter()
        .find(|t| !t.passed)
        .map(|t| format!("{} (observed {:.3})", t.expression, t.observed));

    let passed = report.verdict.passed && !report.verdict.generator_saturated;
    let failure_reason = if let Some(r) = failed_rule {
        Some(r)
    } else if report.verdict.generator_saturated {
        Some("generator saturated".to_string())
    } else if !report.verdict.passed {
        Some(report.verdict.summary.clone())
    } else {
        None
    };

    Ok(RampStepResult {
        step_index,
        phase: phase.to_string(),
        target_rps,
        achieved_rps: report.throughput.rps_mean,
        p50_ms: primary.p50_ms,
        p95_ms: primary.p95_ms,
        p99_ms: primary.p99_ms,
        error_rate: report.throughput.error_rate,
        generator_saturated: report.verdict.generator_saturated,
        passed,
        failure_reason,
    })
}

/// Formats a human-readable Capacity Summary + per-step table + ASCII knee-of-the-curve chart.
pub fn write_ramp_text_report(report: &RampReport, out: &mut dyn Write) -> Result<(), CelerError> {
    writeln!(out, "celer ramp | {}", report.target)?;
    writeln!(out)?;
    writeln!(
        out,
        "Max Sustainable RPS: {:.1} RPS",
        report.max_sustainable_rps
    )?;
    if let Some(bp) = report.breaking_point_rps {
        writeln!(out, "Breaking Point RPS:  {:.1} RPS", bp)?;
    } else {
        writeln!(out, "Breaking Point RPS:  not reached (all steps passed)")?;
    }
    writeln!(out, "Refined (binary):    {}", report.refined)?;
    writeln!(out)?;
    writeln!(
        out,
        "{:<4} {:<9} {:>10} {:>10} {:>9} {:>9} {:>8} {:<6} Notes",
        "#", "Phase", "Target", "Achieved", "p50 ms", "p99 ms", "Err %", "Result"
    )?;
    writeln!(out, "{}", "-".repeat(86))?;
    for s in &report.steps {
        let res = if s.passed { "PASS" } else { "FAIL" };
        let note = s.failure_reason.as_deref().unwrap_or("-");
        writeln!(
            out,
            "{:<4} {:<9} {:>10.1} {:>10.1} {:>9.2} {:>9.2} {:>7.2}% {:<6} {note}",
            s.step_index,
            s.phase,
            s.target_rps,
            s.achieved_rps,
            s.p50_ms,
            s.p99_ms,
            s.error_rate * 100.0,
            res
        )?;
    }
    writeln!(out)?;

    // Compact ASCII knee-of-the-curve chart (target RPS vs p99 latency)
    let max_p99 = report.steps.iter().map(|s| s.p99_ms).fold(1.0f64, f64::max);
    writeln!(out, "Knee-of-the-Curve (Target RPS -> p99 Latency):")?;
    for s in &report.steps {
        let width = ((s.p99_ms / max_p99) * 32.0).round() as usize;
        let bar = if s.passed {
            "#".repeat(width.max(1))
        } else {
            "!".repeat(width.max(1))
        };
        writeln!(
            out,
            "  {:>8.1} RPS | {:<32} ({:.2}ms)",
            s.target_rps, bar, s.p99_ms
        )?;
    }
    Ok(())
}
