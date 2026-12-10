use crate::aggregator::decode_histogram_v2_b64;
use celer_core::{
    CelerError, EXIT_GATE_FAILED, EXIT_OK, LoadModel, REPORT_SCHEMA_VERSION, RunReport,
};
use hdrhistogram::Histogram;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Default deterministic seed for reproducible bootstrap confidence intervals.
pub const DEFAULT_BOOTSTRAP_SEED: u64 = 0xCE1E_2026_0002;
/// Default number of bootstrap resamples (`B = 1000`).
pub const DEFAULT_BOOTSTRAP_RESAMPLES: usize = 1000;
/// Maximum stratified sample size drawn from an `HdrHistogram` for Mann-Whitney U and bootstrap.
const MAX_STRATIFIED_SAMPLES: usize = 2000;

/// Metrics evaluated by `celer compare`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareMetricKind {
    Rps,
    Mean,
    P50,
    P95,
    P99,
    P99_9,
    ErrorRate,
}

impl CompareMetricKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rps => "rps",
            Self::Mean => "mean",
            Self::P50 => "p50",
            Self::P95 => "p95",
            Self::P99 => "p99",
            Self::P99_9 => "p99.9",
            Self::ErrorRate => "error_rate",
        }
    }

    pub fn unit(self) -> &'static str {
        match self {
            Self::Rps => "req/s",
            Self::Mean | Self::P50 | Self::P95 | Self::P99 | Self::P99_9 => "ms",
            Self::ErrorRate => "%",
        }
    }

    pub fn higher_is_better(self) -> bool {
        matches!(self, Self::Rps)
    }

    pub fn parse(raw: &str) -> Result<Self, CelerError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rps" => Ok(Self::Rps),
            "mean" => Ok(Self::Mean),
            "p50" => Ok(Self::P50),
            "p95" => Ok(Self::P95),
            "p99" => Ok(Self::P99),
            "p99.9" | "p99_9" => Ok(Self::P99_9),
            "error_rate" | "errors" => Ok(Self::ErrorRate),
            other => Err(CelerError::ParseError(format!(
                "unknown compare metric '{other}'; expected one of rps, mean, p50, p95, p99, p99.9, error_rate"
            ))),
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Rps,
            Self::Mean,
            Self::P50,
            Self::P95,
            Self::P99,
            Self::P99_9,
            Self::ErrorRate,
        ]
    }
}

/// Statistical classification of a metric change between baseline and candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Regression,
    Improvement,
    WithinNoise,
}

impl std::fmt::Display for Classification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Regression => write!(f, "Regression"),
            Self::Improvement => write!(f, "Improvement"),
            Self::WithinNoise => write!(f, "Within Noise"),
        }
    }
}

/// Configuration options for `compare_reports`.
#[derive(Debug, Clone)]
pub struct CompareOptions {
    /// Minimum relative delta percentage `τ` required to classify a significant change (default `5.0`).
    pub threshold_pct: f64,
    /// Confidence level `1 - α` (default `0.95`, giving `α = 0.05`).
    pub confidence: f64,
    /// Metrics whose `Regression` classification causes exit code `4` (`EXIT_GATE_FAILED`).
    pub gated_metrics: Vec<CompareMetricKind>,
    /// Number of bootstrap resamples (`B = 1000` default).
    pub bootstrap_resamples: usize,
    /// Deterministic PRNG seed for bootstrap resampling.
    pub seed: u64,
}

impl Default for CompareOptions {
    fn default() -> Self {
        Self {
            threshold_pct: 5.0,
            confidence: 0.95,
            gated_metrics: vec![
                CompareMetricKind::Rps,
                CompareMetricKind::P95,
                CompareMetricKind::P99,
                CompareMetricKind::ErrorRate,
            ],
            bootstrap_resamples: DEFAULT_BOOTSTRAP_RESAMPLES,
            seed: DEFAULT_BOOTSTRAP_SEED,
        }
    }
}

/// Per-metric statistical comparison result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricComparison {
    pub metric: CompareMetricKind,
    pub name: String,
    pub unit: String,
    pub higher_is_better: bool,
    pub gated: bool,
    pub baseline: f64,
    pub candidate: f64,
    pub delta_abs: f64,
    pub delta_pct: f64,
    pub p_value: f64,
    pub ci_low_abs: f64,
    pub ci_high_abs: f64,
    pub ci_low_pct: f64,
    pub ci_high_pct: f64,
    pub test_used: String,
    pub classification: Classification,
}

/// Severe upper-tail outlier analysis using Tukey's fence (`Q3 + 3 * IQR`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutlierSummary {
    pub baseline_fence_ms: f64,
    pub candidate_fence_ms: f64,
    pub baseline_outlier_count: u64,
    pub candidate_outlier_count: u64,
    pub baseline_outlier_pct: f64,
    pub candidate_outlier_pct: f64,
    pub outlier_shift_pct: f64,
}

/// Complete statistical diff report produced by `celer compare`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComparisonReport {
    pub schema_version: u32,
    pub baseline_label: String,
    pub candidate_label: String,
    pub latency_mode: String,
    pub warnings: Vec<String>,
    pub metrics: Vec<MetricComparison>,
    pub outliers: Option<OutlierSummary>,
    pub threshold_pct: f64,
    pub confidence: f64,
    pub has_regression: bool,
    pub regressed_metrics: Vec<String>,
    pub exit_code: i32,
}

/// Compares a baseline and candidate `RunReport` with Welch's t-test, Mann-Whitney U,
/// deterministic bootstrapped CIs, and Tukey outlier classification.
pub fn compare_reports(
    baseline: &RunReport,
    candidate: &RunReport,
    baseline_label: impl Into<String>,
    candidate_label: impl Into<String>,
    options: &CompareOptions,
) -> ComparisonReport {
    let alpha = (1.0 - options.confidence).clamp(1e-6, 0.5);
    let threshold_pct = options.threshold_pct.max(0.0);

    let warnings = check_comparability(baseline, candidate);

    // Use CO-corrected latency if both runs are open-loop and have co_corrected summaries.
    let use_co = is_open_loop(&baseline.metadata.load_model)
        && is_open_loop(&candidate.metadata.load_model)
        && baseline.latency.co_corrected.is_some()
        && candidate.latency.co_corrected.is_some();

    let latency_mode = if use_co {
        "co_corrected".to_string()
    } else {
        "raw".to_string()
    };

    let base_lat = if use_co {
        baseline
            .latency
            .co_corrected
            .as_ref()
            .unwrap_or(&baseline.latency.raw)
    } else {
        &baseline.latency.raw
    };
    let cand_lat = if use_co {
        candidate
            .latency
            .co_corrected
            .as_ref()
            .unwrap_or(&candidate.latency.raw)
    } else {
        &candidate.latency.raw
    };

    // Reconstruct lossless HdrHistograms when embedded.
    let base_hist = if use_co {
        baseline
            .latency
            .co_histogram_v2_b64
            .as_deref()
            .and_then(decode_histogram_v2_b64)
            .or_else(|| {
                baseline
                    .latency
                    .histogram_v2_b64
                    .as_deref()
                    .and_then(decode_histogram_v2_b64)
            })
    } else {
        baseline
            .latency
            .histogram_v2_b64
            .as_deref()
            .and_then(decode_histogram_v2_b64)
    };
    let cand_hist = if use_co {
        candidate
            .latency
            .co_histogram_v2_b64
            .as_deref()
            .and_then(decode_histogram_v2_b64)
            .or_else(|| {
                candidate
                    .latency
                    .histogram_v2_b64
                    .as_deref()
                    .and_then(decode_histogram_v2_b64)
            })
    } else {
        candidate
            .latency
            .histogram_v2_b64
            .as_deref()
            .and_then(decode_histogram_v2_b64)
    };

    let base_samples: Vec<f64> = base_hist
        .as_ref()
        .map(|h| extract_stratified_samples_ms(h, MAX_STRATIFIED_SAMPLES))
        .unwrap_or_default();
    let cand_samples: Vec<f64> = cand_hist
        .as_ref()
        .map(|h| extract_stratified_samples_ms(h, MAX_STRATIFIED_SAMPLES))
        .unwrap_or_default();

    let mw_p_value = if !base_samples.is_empty() && !cand_samples.is_empty() {
        mann_whitney_u_p_value(&base_samples, &cand_samples)
    } else {
        welch_t_from_summary(
            base_lat.mean_ms,
            base_lat.stddev_ms,
            base_lat.count,
            cand_lat.mean_ms,
            cand_lat.stddev_ms,
            cand_lat.count,
        )
        .0
    };

    let mut metrics = Vec::with_capacity(CompareMetricKind::all().len());

    // 1. Throughput: RPS (Welch's t-test on per-second series)
    {
        let b_val = baseline.throughput.rps_mean;
        let c_val = candidate.throughput.rps_mean;
        let delta_abs = c_val - b_val;
        let delta_pct = relative_delta_pct(b_val, c_val);
        let (p_val, ci_low_abs, ci_high_abs) = compare_rps_series(
            &baseline.throughput.rps_series,
            &candidate.throughput.rps_series,
            b_val,
            c_val,
            alpha,
        );
        let (ci_low_pct, ci_high_pct) = scale_ci_pct(ci_low_abs, ci_high_abs, b_val);
        let classification = classify_metric(
            CompareMetricKind::Rps,
            delta_abs,
            delta_pct,
            p_val,
            ci_low_abs,
            ci_high_abs,
            alpha,
            threshold_pct,
        );
        metrics.push(MetricComparison {
            metric: CompareMetricKind::Rps,
            name: CompareMetricKind::Rps.as_str().to_string(),
            unit: CompareMetricKind::Rps.unit().to_string(),
            higher_is_better: true,
            gated: options.gated_metrics.contains(&CompareMetricKind::Rps),
            baseline: b_val,
            candidate: c_val,
            delta_abs,
            delta_pct,
            p_value: p_val,
            ci_low_abs,
            ci_high_abs,
            ci_low_pct,
            ci_high_pct,
            test_used: "welch_t".to_string(),
            classification,
        });
    }

    // 2. Mean latency (Welch's t-test)
    {
        let b_val = base_lat.mean_ms;
        let c_val = cand_lat.mean_ms;
        let delta_abs = c_val - b_val;
        let delta_pct = relative_delta_pct(b_val, c_val);
        let (p_val, ci_low_abs, ci_high_abs) = welch_t_from_summary_with_alpha(
            base_lat.mean_ms,
            base_lat.stddev_ms,
            base_lat.count,
            cand_lat.mean_ms,
            cand_lat.stddev_ms,
            cand_lat.count,
            alpha,
        );
        let (ci_low_pct, ci_high_pct) = scale_ci_pct(ci_low_abs, ci_high_abs, b_val);
        let classification = classify_metric(
            CompareMetricKind::Mean,
            delta_abs,
            delta_pct,
            p_val,
            ci_low_abs,
            ci_high_abs,
            alpha,
            threshold_pct,
        );
        metrics.push(MetricComparison {
            metric: CompareMetricKind::Mean,
            name: CompareMetricKind::Mean.as_str().to_string(),
            unit: CompareMetricKind::Mean.unit().to_string(),
            higher_is_better: false,
            gated: options.gated_metrics.contains(&CompareMetricKind::Mean),
            baseline: b_val,
            candidate: c_val,
            delta_abs,
            delta_pct,
            p_value: p_val,
            ci_low_abs,
            ci_high_abs,
            ci_low_pct,
            ci_high_pct,
            test_used: "welch_t".to_string(),
            classification,
        });
    }

    // 3. Quantiles: p50, p95, p99, p99.9 (Mann-Whitney U + deterministic B=1000 bootstrap CIs)
    let quantiles = [
        (
            CompareMetricKind::P50,
            0.50,
            base_lat.p50_ms,
            cand_lat.p50_ms,
        ),
        (
            CompareMetricKind::P95,
            0.95,
            base_lat.p95_ms,
            cand_lat.p95_ms,
        ),
        (
            CompareMetricKind::P99,
            0.99,
            base_lat.p99_ms,
            cand_lat.p99_ms,
        ),
        (
            CompareMetricKind::P99_9,
            0.999,
            base_lat.p99_9_ms,
            cand_lat.p99_9_ms,
        ),
    ];

    let mut rng = SmallRng::seed_from_u64(options.seed);
    let bootstrap_cis = if !base_samples.is_empty() && !cand_samples.is_empty() {
        Some(bootstrap_quantile_cis(
            &base_samples,
            &cand_samples,
            &[0.50, 0.95, 0.99, 0.999],
            options.bootstrap_resamples.max(100),
            alpha,
            &mut rng,
        ))
    } else {
        None
    };

    for (idx, (kind, _q, b_val, c_val)) in quantiles.into_iter().enumerate() {
        let delta_abs = c_val - b_val;
        let delta_pct = relative_delta_pct(b_val, c_val);
        let (ci_low_abs, ci_high_abs) = if let Some(ref cis) = bootstrap_cis {
            cis[idx]
        } else {
            // Fallback when histogram_v2_b64 is absent: use delta itself as degenerate CI.
            (delta_abs, delta_abs)
        };
        let (ci_low_pct, ci_high_pct) = scale_ci_pct(ci_low_abs, ci_high_abs, b_val);
        let classification = classify_metric(
            kind,
            delta_abs,
            delta_pct,
            mw_p_value,
            ci_low_abs,
            ci_high_abs,
            alpha,
            threshold_pct,
        );
        metrics.push(MetricComparison {
            metric: kind,
            name: kind.as_str().to_string(),
            unit: kind.unit().to_string(),
            higher_is_better: false,
            gated: options.gated_metrics.contains(&kind),
            baseline: b_val,
            candidate: c_val,
            delta_abs,
            delta_pct,
            p_value: mw_p_value,
            ci_low_abs,
            ci_high_abs,
            ci_low_pct,
            ci_high_pct,
            test_used: "mann_whitney_u+bootstrap".to_string(),
            classification,
        });
    }

    // 4. Error rate (two-proportion z-test; reported in percentage points 0..100)
    {
        let b_pct = baseline.throughput.error_rate * 100.0;
        let c_pct = candidate.throughput.error_rate * 100.0;
        let delta_abs = c_pct - b_pct;
        let delta_pct = if b_pct.abs() < 1e-12 {
            if c_pct.abs() < 1e-12 {
                0.0
            } else {
                // Absolute percentage point increase treated directly when baseline error rate is 0.
                c_pct * 100.0
            }
        } else {
            ((c_pct - b_pct) / b_pct) * 100.0
        };
        let (p_val, ci_low_abs, ci_high_abs) = two_proportion_z_test(
            baseline.throughput.total_failed,
            baseline.throughput.total_attempted,
            candidate.throughput.total_failed,
            candidate.throughput.total_attempted,
            alpha,
        );
        let (ci_low_pct, ci_high_pct) = scale_ci_pct(ci_low_abs, ci_high_abs, b_pct);
        let classification = classify_metric(
            CompareMetricKind::ErrorRate,
            delta_abs,
            delta_pct,
            p_val,
            ci_low_abs,
            ci_high_abs,
            alpha,
            threshold_pct,
        );
        metrics.push(MetricComparison {
            metric: CompareMetricKind::ErrorRate,
            name: CompareMetricKind::ErrorRate.as_str().to_string(),
            unit: CompareMetricKind::ErrorRate.unit().to_string(),
            higher_is_better: false,
            gated: options
                .gated_metrics
                .contains(&CompareMetricKind::ErrorRate),
            baseline: b_pct,
            candidate: c_pct,
            delta_abs,
            delta_pct,
            p_value: p_val,
            ci_low_abs,
            ci_high_abs,
            ci_low_pct,
            ci_high_pct,
            test_used: "two_proportion_z".to_string(),
            classification,
        });
    }

    let outliers = match (&base_hist, &cand_hist) {
        (Some(bh), Some(ch)) => Some(compute_outliers(bh, ch)),
        _ => None,
    };

    let regressed_metrics: Vec<String> = metrics
        .iter()
        .filter(|m| m.gated && m.classification == Classification::Regression)
        .map(|m| m.name.clone())
        .collect();
    let has_regression = !regressed_metrics.is_empty();
    let exit_code = if has_regression {
        EXIT_GATE_FAILED
    } else {
        EXIT_OK
    };

    ComparisonReport {
        schema_version: REPORT_SCHEMA_VERSION,
        baseline_label: baseline_label.into(),
        candidate_label: candidate_label.into(),
        latency_mode,
        warnings,
        metrics,
        outliers,
        threshold_pct,
        confidence: options.confidence,
        has_regression,
        regressed_metrics,
        exit_code,
    }
}

fn is_open_loop(model: &LoadModel) -> bool {
    matches!(
        model,
        LoadModel::OpenLoop { .. }
            | LoadModel::Staged {
                mode: celer_core::StageUnit::Rps,
                ..
            }
    )
}

fn load_model_tag(model: &LoadModel) -> &'static str {
    match model {
        LoadModel::ClosedLoop { .. } => "closed_loop",
        LoadModel::OpenLoop { .. } => "open_loop",
        LoadModel::Staged { .. } => "staged",
        LoadModel::CapacityRamp { .. } => "capacity_ramp",
    }
}

fn check_comparability(baseline: &RunReport, candidate: &RunReport) -> Vec<String> {
    let mut warnings = Vec::new();
    if baseline.metadata.target != candidate.metadata.target {
        warnings.push(format!(
            "Target URLs differ: baseline='{}' vs candidate='{}'",
            baseline.metadata.target, candidate.metadata.target
        ));
    }
    if baseline.metadata.protocol != candidate.metadata.protocol {
        warnings.push(format!(
            "Protocols differ: baseline='{}' vs candidate='{}'",
            baseline.metadata.protocol, candidate.metadata.protocol
        ));
    }
    let bm = load_model_tag(&baseline.metadata.load_model);
    let cm = load_model_tag(&candidate.metadata.load_model);
    if bm != cm {
        warnings.push(format!(
            "Load models differ: baseline='{bm}' vs candidate='{cm}'"
        ));
    }
    if baseline.verdict.generator_saturated || candidate.verdict.generator_saturated {
        warnings.push(format!(
            "Generator saturation detected (baseline={}, candidate={}); results may reflect client limits",
            baseline.verdict.generator_saturated, candidate.verdict.generator_saturated
        ));
    }
    warnings
}

fn relative_delta_pct(baseline: f64, candidate: f64) -> f64 {
    if baseline.abs() < 1e-12 {
        if candidate.abs() < 1e-12 {
            0.0
        } else if candidate > 0.0 {
            100.0
        } else {
            -100.0
        }
    } else {
        ((candidate - baseline) / baseline) * 100.0
    }
}

fn scale_ci_pct(ci_low_abs: f64, ci_high_abs: f64, baseline: f64) -> (f64, f64) {
    if baseline.abs() < 1e-12 {
        (0.0, 0.0)
    } else {
        (
            (ci_low_abs / baseline) * 100.0,
            (ci_high_abs / baseline) * 100.0,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_metric(
    kind: CompareMetricKind,
    delta_abs: f64,
    delta_pct: f64,
    p_value: f64,
    ci_low_abs: f64,
    ci_high_abs: f64,
    alpha: f64,
    threshold_pct: f64,
) -> Classification {
    // 1. Statistical significance gate: p < alpha
    if p_value >= alpha {
        return Classification::WithinNoise;
    }

    // 2. Confidence interval must exclude 0 (strictly positive or strictly negative)
    let ci_excludes_zero =
        (ci_low_abs > 0.0 && ci_high_abs > 0.0) || (ci_low_abs < 0.0 && ci_high_abs < 0.0);
    if !ci_excludes_zero {
        return Classification::WithinNoise;
    }

    // 3. Practical significance gate: |Δ%| > τ (for error_rate with 0 baseline, use delta_abs > threshold_pct / 100.0 or delta_pct)
    let exceeds_threshold = if kind == CompareMetricKind::ErrorRate {
        delta_pct.abs() > threshold_pct || delta_abs.abs() > (threshold_pct / 100.0)
    } else {
        delta_pct.abs() > threshold_pct
    };
    if !exceeds_threshold {
        return Classification::WithinNoise;
    }

    if kind.higher_is_better() {
        if delta_abs < 0.0 {
            Classification::Regression
        } else {
            Classification::Improvement
        }
    } else if delta_abs > 0.0 {
        Classification::Regression
    } else {
        Classification::Improvement
    }
}

/// Extracts a deterministic stratified sample (in ms) from an `HdrHistogram`.
pub fn extract_stratified_samples_ms(h: &Histogram<u64>, max_samples: usize) -> Vec<f64> {
    let n = h.len() as usize;
    if n == 0 {
        return Vec::new();
    }
    if n <= max_samples {
        let mut out = Vec::with_capacity(n);
        for v in h.iter_recorded() {
            let ms = v.value_iterated_to() as f64 / 1_000_000.0;
            for _ in 0..v.count_at_value() {
                out.push(ms);
            }
        }
        return out;
    }
    // Single-pass stratified quantile grid preserving exact empirical CDF across the full tail.
    let mut out = Vec::with_capacity(max_samples);
    let total_f = h.len() as f64;
    let max_f = max_samples as f64;
    let mut next_i = 0usize;
    let mut next_target = ((0.5 / max_f) * total_f).ceil().max(1.0) as u64;
    let mut cum = 0u64;
    for v in h.iter_recorded() {
        cum += v.count_at_value();
        let ms = v.value_iterated_to() as f64 / 1_000_000.0;
        while next_i < max_samples && cum >= next_target {
            out.push(ms);
            next_i += 1;
            if next_i < max_samples {
                next_target = (((next_i as f64 + 0.5) / max_f) * total_f).ceil().max(1.0) as u64;
            }
        }
        if next_i >= max_samples {
            break;
        }
    }
    while out.len() < max_samples {
        out.push(h.max() as f64 / 1_000_000.0);
    }
    out
}

/// Computes `(p_value, ci_low_abs, ci_high_abs)` for RPS series via Welch's t-test.
fn compare_rps_series(
    base_series: &[u64],
    cand_series: &[u64],
    base_mean: f64,
    cand_mean: f64,
    alpha: f64,
) -> (f64, f64, f64) {
    let b: Vec<f64> = base_series.iter().map(|&v| v as f64).collect();
    let c: Vec<f64> = cand_series.iter().map(|&v| v as f64).collect();
    if b.len() >= 2 && c.len() >= 2 {
        let (bm, bsd) = mean_and_stddev(&b);
        let (cm, csd) = mean_and_stddev(&c);
        let (p, ci_lo, ci_hi) = welch_t_from_summary_with_alpha(
            bm,
            bsd,
            b.len() as u64,
            cm,
            csd,
            c.len() as u64,
            alpha,
        );
        // Shift CI to center on actual mean delta if trimmed tail second differed slightly.
        let delta_mean = cand_mean - base_mean;
        let series_delta = cm - bm;
        let shift = delta_mean - series_delta;
        return (p, ci_lo + shift, ci_hi + shift);
    }
    // Single-second run fallback: cannot compute variance across seconds -> within noise unless large sample.
    let delta = cand_mean - base_mean;
    (1.0, delta, delta)
}

fn mean_and_stddev(xs: &[f64]) -> (f64, f64) {
    if xs.is_empty() {
        return (0.0, 0.0);
    }
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    if xs.len() < 2 {
        return (mean, 0.0);
    }
    let var = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
    (mean, var.sqrt())
}

/// Welch's two-sample t-test from summary statistics `(mean, stddev, n)` at `alpha = 0.05`.
pub fn welch_t_from_summary(
    mean1: f64,
    sd1: f64,
    n1: u64,
    mean2: f64,
    sd2: f64,
    n2: u64,
) -> (f64, f64, f64) {
    welch_t_from_summary_with_alpha(mean1, sd1, n1, mean2, sd2, n2, 0.05)
}

fn welch_t_from_summary_with_alpha(
    mean1: f64,
    sd1: f64,
    n1: u64,
    mean2: f64,
    sd2: f64,
    n2: u64,
    alpha: f64,
) -> (f64, f64, f64) {
    let delta = mean2 - mean1;
    if n1 < 2 || n2 < 2 {
        return (1.0, delta, delta);
    }
    let v1 = (sd1 * sd1) / (n1 as f64);
    let v2 = (sd2 * sd2) / (n2 as f64);
    let se_sq = v1 + v2;
    if se_sq <= 1e-24 {
        if delta.abs() <= 1e-12 {
            return (1.0, 0.0, 0.0);
        }
        return (0.0, delta, delta);
    }
    let se = se_sq.sqrt();
    let t = delta / se;
    // Welch-Satterthwaite degrees of freedom
    let denom = (v1 * v1) / ((n1 - 1) as f64) + (v2 * v2) / ((n2 - 1) as f64);
    let df = if denom > 0.0 {
        (se_sq * se_sq) / denom
    } else {
        (n1 + n2 - 2) as f64
    }
    .max(1.0);

    let p_value = student_t_two_tailed_p(t.abs(), df);
    let z = normal_quantile(1.0 - alpha / 2.0);
    // Slight finite-df inflation (Cornish-Fisher approximation for t critical value)
    let t_crit = z + (z.powi(3) + z) / (4.0 * df);
    let margin = t_crit * se;
    (p_value, delta - margin, delta + margin)
}

/// Two-sided Mann-Whitney U test p-value with tie correction.
pub fn mann_whitney_u_p_value(baseline: &[f64], candidate: &[f64]) -> f64 {
    let n1 = baseline.len();
    let n2 = candidate.len();
    if n1 == 0 || n2 == 0 {
        return 1.0;
    }

    let n = (n1 + n2) as f64;
    let mut rank_sum_cand = 0.0f64;
    let mut tie_term = 0.0f64;

    // Require all values to be finite before using the merge-scan fast path; `±inf` or `NaN`
    // would produce `NaN` on `(x - group_val).abs() <= 1e-12` and fail to advance indices.
    let both_sorted = baseline.iter().all(|v| v.is_finite())
        && candidate.iter().all(|v| v.is_finite())
        && baseline.windows(2).all(|w| w[0] <= w[1])
        && candidate.windows(2).all(|w| w[0] <= w[1]);

    if both_sorted {
        // Zero-allocation O(N1 + N2) merge rank scan on pre-sorted stratified samples.
        let mut i1 = 0usize;
        let mut i2 = 0usize;
        let mut pos = 0usize;
        while i1 < n1 || i2 < n2 {
            let group_val = match (baseline.get(i1), candidate.get(i2)) {
                (Some(&a), Some(&b)) => a.min(b),
                (Some(&a), None) => a,
                (None, Some(&b)) => b,
                (None, None) => break,
            };
            let mut b_cnt = 0usize;
            while i1 < n1 && (baseline[i1] - group_val).abs() <= 1e-12 {
                i1 += 1;
                b_cnt += 1;
            }
            let mut c_cnt = 0usize;
            while i2 < n2 && (candidate[i2] - group_val).abs() <= 1e-12 {
                i2 += 1;
                c_cnt += 1;
            }
            let total_cnt = b_cnt + c_cnt;
            let avg_rank = ((pos + 1) + (pos + total_cnt)) as f64 / 2.0;
            rank_sum_cand += (c_cnt as f64) * avg_rank;
            if total_cnt > 1 {
                let tc = total_cnt as f64;
                tie_term += tc.powi(3) - tc;
            }
            pos += total_cnt;
        }
    } else {
        let mut combined: Vec<(f64, bool)> = Vec::with_capacity(n1 + n2);
        for &v in baseline {
            combined.push((v, false));
        }
        for &v in candidate {
            combined.push((v, true));
        }
        combined.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));

        let mut i = 0;
        while i < combined.len() {
            let mut j = i + 1;
            while j < combined.len() && (combined[j].0 - combined[i].0).abs() <= 1e-12 {
                j += 1;
            }
            let tie_count = (j - i) as f64;
            let avg_rank = ((i + 1) + j) as f64 / 2.0;
            for &(_, is_cand) in &combined[i..j] {
                if is_cand {
                    rank_sum_cand += avg_rank;
                }
            }
            if tie_count > 1.0 {
                tie_term += tie_count.powi(3) - tie_count;
            }
            i = j;
        }
    }

    let n1_f = n1 as f64;
    let n2_f = n2 as f64;
    let u_cand = rank_sum_cand - (n2_f * (n2_f + 1.0)) / 2.0;
    let mean_u = (n1_f * n2_f) / 2.0;

    let tie_correction = if n > 1.0 {
        tie_term / (n * (n - 1.0))
    } else {
        0.0
    };
    let var_u = (n1_f * n2_f / 12.0) * ((n + 1.0) - tie_correction);
    if var_u <= 1e-18 {
        return 1.0;
    }

    // Continuity correction
    let diff = (u_cand - mean_u).abs();
    let z = ((diff - 0.5).max(0.0)) / var_u.sqrt();
    normal_two_tailed_p(z)
}

/// Deterministic bootstrap confidence intervals for quantile deltas (`candidate_q - baseline_q`).
fn bootstrap_quantile_cis(
    baseline: &[f64],
    candidate: &[f64],
    quantiles: &[f64],
    resamples: usize,
    alpha: f64,
    rng: &mut SmallRng,
) -> Vec<(f64, f64)> {
    let n1 = baseline.len();
    let n2 = candidate.len();
    let mut deltas: Vec<Vec<f64>> = quantiles
        .iter()
        .map(|_| Vec::with_capacity(resamples))
        .collect();

    let mut buf1 = Vec::with_capacity(n1);
    let mut buf2 = Vec::with_capacity(n2);
    let idxs1: Vec<usize> = quantiles
        .iter()
        .map(|&q| {
            if n1 == 0 {
                0
            } else {
                (((q.clamp(0.0, 1.0)) * (n1 - 1) as f64).round() as usize).min(n1 - 1)
            }
        })
        .collect();
    let idxs2: Vec<usize> = quantiles
        .iter()
        .map(|&q| {
            if n2 == 0 {
                0
            } else {
                (((q.clamp(0.0, 1.0)) * (n2 - 1) as f64).round() as usize).min(n2 - 1)
            }
        })
        .collect();
    let ascending = quantiles.windows(2).all(|w| w[0] <= w[1]);

    for _ in 0..resamples {
        buf1.clear();
        buf2.clear();
        for _ in 0..n1 {
            buf1.push(baseline[rng.gen_range(0..n1)]);
        }
        for _ in 0..n2 {
            buf2.push(candidate[rng.gen_range(0..n2)]);
        }
        if ascending && n1 > 0 && n2 > 0 {
            let mut off1 = 0usize;
            let mut off2 = 0usize;
            for qi in 0..quantiles.len() {
                let target1 = idxs1[qi];
                let (_, &mut q1, _) =
                    buf1[off1..].select_nth_unstable_by(target1 - off1, f64::total_cmp);
                off1 = target1;
                let target2 = idxs2[qi];
                let (_, &mut q2, _) =
                    buf2[off2..].select_nth_unstable_by(target2 - off2, f64::total_cmp);
                off2 = target2;
                deltas[qi].push(q2 - q1);
            }
        } else {
            buf1.sort_unstable_by(f64::total_cmp);
            buf2.sort_unstable_by(f64::total_cmp);
            for (qi, &q) in quantiles.iter().enumerate() {
                let q1 = sorted_quantile(&buf1, q);
                let q2 = sorted_quantile(&buf2, q);
                deltas[qi].push(q2 - q1);
            }
        }
    }

    let lo_q = (alpha / 2.0).clamp(0.0, 0.5);
    let hi_q = (1.0 - alpha / 2.0).clamp(0.5, 1.0);

    deltas
        .into_iter()
        .map(|mut d| {
            d.sort_unstable_by(f64::total_cmp);
            (sorted_quantile(&d, lo_q), sorted_quantile(&d, hi_q))
        })
        .collect()
}

fn sorted_quantile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((q.clamp(0.0, 1.0)) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Two-proportion z-test for error rate differences (returns CI in percentage points 0..100).
fn two_proportion_z_test(
    fail1: u64,
    total1: u64,
    fail2: u64,
    total2: u64,
    alpha: f64,
) -> (f64, f64, f64) {
    if total1 == 0 || total2 == 0 {
        return (1.0, 0.0, 0.0);
    }
    let n1 = total1 as f64;
    let n2 = total2 as f64;
    let p1 = fail1 as f64 / n1;
    let p2 = fail2 as f64 / n2;
    let delta = (p2 - p1) * 100.0;

    let p_pool = (fail1 + fail2) as f64 / (n1 + n2);
    let se_pool = (p_pool * (1.0 - p_pool) * (1.0 / n1 + 1.0 / n2)).sqrt();
    let p_value = if se_pool <= 1e-18 {
        if (p2 - p1).abs() <= 1e-12 { 1.0 } else { 0.0 }
    } else {
        let z = (p2 - p1).abs() / se_pool;
        normal_two_tailed_p(z)
    };

    let se_unpooled = (p1 * (1.0 - p1) / n1 + p2 * (1.0 - p2) / n2).sqrt() * 100.0;
    let z_crit = normal_quantile(1.0 - alpha / 2.0);
    let margin = z_crit * se_unpooled;
    (p_value, delta - margin, delta + margin)
}

/// Computes Tukey severe upper-tail outlier counts (`> Q3 + 3 * IQR`) directly from `HdrHistogram`s.
fn compute_outliers(base: &Histogram<u64>, cand: &Histogram<u64>) -> OutlierSummary {
    let (b_fence, b_cnt, b_pct) = histogram_tukey_outliers(base);
    let (c_fence, c_cnt, c_pct) = histogram_tukey_outliers(cand);
    OutlierSummary {
        baseline_fence_ms: b_fence,
        candidate_fence_ms: c_fence,
        baseline_outlier_count: b_cnt,
        candidate_outlier_count: c_cnt,
        baseline_outlier_pct: b_pct,
        candidate_outlier_pct: c_pct,
        outlier_shift_pct: c_pct - b_pct,
    }
}

fn histogram_tukey_outliers(h: &Histogram<u64>) -> (f64, u64, f64) {
    if h.is_empty() {
        return (0.0, 0, 0.0);
    }
    let q1 = h.value_at_quantile(0.25) as f64;
    let q3 = h.value_at_quantile(0.75) as f64;
    let iqr = (q3 - q1).max(0.0);
    let fence_ns = (q3 + 3.0 * iqr).ceil() as u64;
    let max_v = h.max();
    let count = if fence_ns < max_v {
        h.count_between(fence_ns.saturating_add(1), max_v)
    } else {
        0
    };
    let pct = (count as f64 / h.len() as f64) * 100.0;
    (fence_ns as f64 / 1_000_000.0, count, pct)
}

// ============================================================================
// Pure-Rust Special Functions (Normal CDF / Quantile & Student's t p-value)
// ============================================================================

/// Complementary error function `erfc(x)` accurate to ~1.5e-7 (Abramowitz & Stegun 7.1.26).
fn erfc_approx(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let poly = t
        * (-z * z - 1.26551223
            + t * (1.00002368
                + t * (0.37409196
                    + t * (0.09678418
                        + t * (-0.18628806
                            + t * (0.27886807
                                + t * (-1.13520398
                                    + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))))
            .exp();
    if x >= 0.0 { poly } else { 2.0 - poly }
}

fn normal_two_tailed_p(z_abs: f64) -> f64 {
    erfc_approx(z_abs / std::f64::consts::SQRT_2).clamp(0.0, 1.0)
}

/// Rational approximation for standard normal quantile (Acklam's algorithm).
fn normal_quantile(p: f64) -> f64 {
    let p = p.clamp(1e-12, 1.0 - 1e-12);
    const A: [f64; 6] = [
        -3.969683028665376e+01,
        2.209460984245205e+02,
        -2.759285104469687e+02,
        1.383_577_518_672_69e2,
        -3.066479806614716e+01,
        2.506628277459239e+00,
    ];
    const B: [f64; 5] = [
        -5.447609879822406e+01,
        1.615858368580409e+02,
        -1.556989798598866e+02,
        6.680131188771972e+01,
        -1.328068155288572e+01,
    ];
    const C: [f64; 6] = [
        -7.784894002430293e-03,
        -3.223964580411365e-01,
        -2.400758277161838e+00,
        -2.549732539343734e+00,
        4.374664141464968e+00,
        2.938163982698783e+00,
    ];
    const D: [f64; 4] = [
        7.784695709041462e-03,
        3.224671290700398e-01,
        2.445134137142996e+00,
        3.754408661907416e+00,
    ];

    let p_low = 0.02425;
    let p_high = 1.0 - p_low;

    if p < p_low {
        let q = (-2.0 * p.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= p_high {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - p).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    }
}

/// Two-tailed p-value for Student's t distribution: `p = I_{df/(df+t^2)}(df/2, 1/2)`.
fn student_t_two_tailed_p(t_abs: f64, df: f64) -> f64 {
    if !t_abs.is_finite() {
        return 0.0;
    }
    if df > 1e5 {
        return normal_two_tailed_p(t_abs);
    }
    let x = df / (df + t_abs * t_abs);
    regularized_incomplete_beta(x, df * 0.5, 0.5).clamp(0.0, 1.0)
}

/// Log-gamma via Lanczos approximation.
fn ln_gamma(z: f64) -> f64 {
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let z = z - 1.0;
    let mut x = COEFFS[0];
    for (i, &c) in COEFFS.iter().enumerate().skip(1) {
        x += c / (z + i as f64);
    }
    let t = z + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + x.ln()
}

/// Regularized incomplete beta function `I_x(a, b)` via Lentz's continued fraction.
fn regularized_incomplete_beta(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let ln_bt = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    let bt = ln_bt.exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        bt * betacf(x, a, b) / a
    } else {
        1.0 - bt * betacf(1.0 - x, b, a) / b
    }
}

fn betacf(x: f64, a: f64, b: f64) -> f64 {
    const MAX_ITER: usize = 200;
    const EPS: f64 = 3.0e-12;
    const FPMIN: f64 = 1.0e-30;

    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;

    for m in 1..=MAX_ITER {
        let m_f = m as f64;
        let m2 = 2.0 * m_f;
        let aa = m_f * (b - m_f) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;

        let aa = -(a + m_f) * (qab + m_f) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < EPS {
            break;
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MetricsAggregator, WorkerMetrics};
    use celer_core::{ClientTelemetry, EngineMode, PhaseTimings, RunMetadata, WorkerModel};
    use chrono::Utc;

    fn make_synthetic_report(base_latency_ms: u64, count: usize, rps_per_sec: u64) -> RunReport {
        let mut w = WorkerMetrics::new(0, false, 10);
        let phases = PhaseTimings {
            ttfb_ns: base_latency_ms * 1_000_000,
            connection_reused: true,
            ..Default::default()
        };
        for i in 0..count {
            let jitter_us = (i % 7) as u64 * 100;
            let lat_ns = base_latency_ms * 1_000_000 + jitter_us * 1_000;
            let sec = (i / (rps_per_sec.max(1) as usize)).min(9);
            w.record_success(200, lat_ns, None, None, &phases, 64, 128, sec, true);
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
            workers: 1,
            load_model: LoadModel::ClosedLoop {
                concurrency: 4,
                think_time: None,
            },
            interrupted: false,
        };
        MetricsAggregator::aggregate(
            &[w],
            meta,
            5.0,
            ClientTelemetry::default(),
            Vec::new(),
            &[],
            false,
            Vec::new(),
        )
    }

    #[test]
    fn detects_10ms_latency_regression_with_exit_4() {
        let base = make_synthetic_report(5, 500, 100);
        let cand = make_synthetic_report(15, 500, 100);
        let cmp = compare_reports(&base, &cand, "@prev", "@last", &CompareOptions::default());

        assert!(cmp.has_regression);
        assert_eq!(cmp.exit_code, EXIT_GATE_FAILED);
        assert!(cmp.regressed_metrics.contains(&"p99".to_string()));
        assert!(cmp.regressed_metrics.contains(&"p95".to_string()));
        let p99 = cmp
            .metrics
            .iter()
            .find(|m| m.metric == CompareMetricKind::P99)
            .unwrap();
        assert_eq!(p99.classification, Classification::Regression);
        assert!(p99.p_value < 0.001);
        assert!(p99.ci_low_abs > 5.0);
    }

    #[test]
    fn identical_runs_are_within_noise_exit_0() {
        let base = make_synthetic_report(10, 500, 100);
        let cand = make_synthetic_report(10, 500, 100);
        let cmp = compare_reports(&base, &cand, "@prev", "@last", &CompareOptions::default());

        assert!(!cmp.has_regression);
        assert_eq!(cmp.exit_code, EXIT_OK);
        for m in &cmp.metrics {
            assert_eq!(m.classification, Classification::WithinNoise);
        }
    }

    #[test]
    fn detects_latency_improvement() {
        let base = make_synthetic_report(20, 500, 100);
        let cand = make_synthetic_report(5, 500, 100);
        let cmp = compare_reports(&base, &cand, "base", "cand", &CompareOptions::default());

        assert!(!cmp.has_regression);
        assert_eq!(cmp.exit_code, EXIT_OK);
        let p99 = cmp
            .metrics
            .iter()
            .find(|m| m.metric == CompareMetricKind::P99)
            .unwrap();
        assert_eq!(p99.classification, Classification::Improvement);
    }

    #[test]
    fn comparability_warnings_surface_target_and_protocol_mismatches() {
        let base = make_synthetic_report(5, 200, 50);
        let mut cand = make_synthetic_report(5, 200, 50);
        cand.metadata.target = "http://127.0.0.1:9999/other".into();
        cand.metadata.protocol = "HTTP/2".into();
        let cmp = compare_reports(&base, &cand, "a", "b", &CompareOptions::default());
        assert_eq!(cmp.warnings.len(), 2);
    }

    #[test]
    fn student_t_p_value_matches_standard_reference() {
        // t = 2.262, df = 9 -> two-tailed p ≈ 0.05
        let p = student_t_two_tailed_p(2.262, 9.0);
        assert!((p - 0.05).abs() < 0.002, "got p={p}");
    }

    #[test]
    fn mann_whitney_u_handles_nan_and_infinity_without_looping() {
        let p_inf = mann_whitney_u_p_value(&[1.0, f64::INFINITY], &[2.0, f64::INFINITY]);
        assert!((0.0..=1.0).contains(&p_inf));

        let p_neg_inf =
            mann_whitney_u_p_value(&[f64::NEG_INFINITY, 1.0], &[f64::NEG_INFINITY, 2.0]);
        assert!((0.0..=1.0).contains(&p_neg_inf));

        let p_nan = mann_whitney_u_p_value(&[1.0, f64::NAN, 3.0], &[2.0, 4.0]);
        assert!((0.0..=1.0).contains(&p_nan));
    }
}
