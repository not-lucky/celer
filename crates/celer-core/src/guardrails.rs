use crate::config::{LoadModel, RunConfig};
use crate::error::CelerError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use url::Url;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Guardrails {
    pub allow_hosts: Vec<String>,
    /// Set when tightening two non-empty `allow_hosts` lists produces an empty intersection.
    #[serde(default)]
    pub deny_all: bool,
    pub max_rate: Option<f64>,
    pub max_concurrency: Option<usize>,
    pub max_requests: Option<u64>,
    pub max_duration: Option<Duration>,
}

impl Guardrails {
    /// Tightens `self` with stricter ceilings from `other` (never widens).
    pub fn tighten_with(&mut self, other: &Guardrails) {
        self.deny_all |= other.deny_all;
        if self.deny_all {
            self.allow_hosts.clear();
        } else if !other.allow_hosts.is_empty() {
            if self.allow_hosts.is_empty() {
                self.allow_hosts = other.allow_hosts.clone();
            } else {
                // Symmetric intersection: keep every pattern from `self` allowed by `other`
                // and every narrower pattern from `other` allowed by `self`.
                let mut merged = Vec::new();
                for h in &self.allow_hosts {
                    if other.allow_hosts.iter().any(|o| pattern_matches_host(o, h))
                        && !merged.iter().any(|m: &String| m.eq_ignore_ascii_case(h))
                    {
                        merged.push(h.clone());
                    }
                }
                for o in &other.allow_hosts {
                    if self.allow_hosts.iter().any(|h| pattern_matches_host(h, o))
                        && !merged.iter().any(|m: &String| m.eq_ignore_ascii_case(o))
                    {
                        merged.push(o.clone());
                    }
                }
                self.allow_hosts = merged;
                if self.allow_hosts.is_empty() {
                    // Never fail open to unrestricted when two non-empty allowlists are disjoint.
                    self.deny_all = true;
                }
            }
        }
        if let Some(mr) = other.max_rate {
            self.max_rate = Some(self.max_rate.map_or(mr, |cur| cur.min(mr)));
        }
        if let Some(mc) = other.max_concurrency {
            self.max_concurrency = Some(self.max_concurrency.map_or(mc, |cur| cur.min(mc)));
        }
        if let Some(mn) = other.max_requests {
            self.max_requests = Some(self.max_requests.map_or(mn, |cur| cur.min(mn)));
        }
        if let Some(md) = other.max_duration {
            self.max_duration = Some(self.max_duration.map_or(md, |cur| cur.min(md)));
        }
    }

    /// Validates a `RunConfig` and all target URLs before any socket or DNS work begins.
    pub fn validate_pre_flight(&self, config: &RunConfig, urls: &[&Url]) -> Result<(), CelerError> {
        for url in urls {
            self.validate_url(url)?;
        }

        if let Some(max_dur) = self.max_duration {
            if config.warmup > max_dur {
                return Err(CelerError::GuardrailViolation(format!(
                    "requested warmup {:?} exceeds max_duration guardrail {max_dur:?}",
                    config.warmup
                )));
            }
            match config.duration {
                None if config.max_requests.is_none() => {
                    return Err(CelerError::GuardrailViolation(format!(
                        "soak mode (-z 0) is forbidden when max_duration guardrail ({max_dur:?}) is active"
                    )));
                }
                Some(d) if d.is_zero() => {
                    return Err(CelerError::GuardrailViolation(format!(
                        "soak mode (-z 0) is forbidden when max_duration guardrail ({max_dur:?}) is active"
                    )));
                }
                Some(d) => {
                    let total = config.warmup.checked_add(d);
                    if total.is_none_or(|t| t > max_dur) {
                        return Err(CelerError::GuardrailViolation(format!(
                            "requested warmup ({:?}) + duration ({d:?}) exceeds max_duration guardrail {max_dur:?}",
                            config.warmup
                        )));
                    }
                }
                _ => {}
            }
        }

        if let Some(max_req) = self.max_requests {
            if let Some(n) = config.max_requests
                && n > max_req
            {
                return Err(CelerError::GuardrailViolation(format!(
                    "requested count {n} exceeds max_requests guardrail {max_req}"
                )));
            }
        }

        match &config.load_model {
            LoadModel::ClosedLoop { concurrency, .. } => {
                if let Some(max_c) = self.max_concurrency
                    && *concurrency > max_c
                {
                    return Err(CelerError::GuardrailViolation(format!(
                        "requested concurrency {concurrency} exceeds max_concurrency guardrail {max_c}"
                    )));
                }
            }
            LoadModel::OpenLoop {
                rate_rps,
                max_in_flight,
                ..
            } => {
                if let Some(max_r) = self.max_rate
                    && *rate_rps > max_r
                {
                    return Err(CelerError::GuardrailViolation(format!(
                        "requested rate {rate_rps} RPS exceeds max_rate guardrail {max_r} RPS"
                    )));
                }
                if let Some(max_c) = self.max_concurrency
                    && *max_in_flight > max_c
                {
                    return Err(CelerError::GuardrailViolation(format!(
                        "max_in_flight {max_in_flight} exceeds max_concurrency guardrail {max_c}"
                    )));
                }
                if let (Some(max_req), Some(dur)) = (self.max_requests, config.duration) {
                    let est = (*rate_rps * dur.as_secs_f64()).ceil() as u64;
                    if est > max_req {
                        return Err(CelerError::GuardrailViolation(format!(
                            "estimated open-loop requests ({est}) exceeds max_requests guardrail {max_req}"
                        )));
                    }
                }
            }
            LoadModel::Staged { stages, mode } => {
                if let Some(max_dur) = self.max_duration {
                    let total_dur = stages
                        .iter()
                        .try_fold(config.warmup, |acc, s| acc.checked_add(s.duration));
                    if total_dur.is_none_or(|t| t > max_dur) {
                        return Err(CelerError::GuardrailViolation(format!(
                            "warmup ({:?}) + total staged duration exceeds max_duration guardrail {max_dur:?}",
                            config.warmup
                        )));
                    }
                }
                for stage in stages {
                    match mode {
                        crate::config::StageUnit::Rps => {
                            if let Some(max_r) = self.max_rate
                                && stage.target > max_r
                            {
                                return Err(CelerError::GuardrailViolation(format!(
                                    "stage target {} RPS exceeds max_rate guardrail {max_r} RPS",
                                    stage.target
                                )));
                            }
                        }
                        crate::config::StageUnit::VirtualUsers => {
                            if let Some(max_c) = self.max_concurrency
                                && (stage.target as usize) > max_c
                            {
                                return Err(CelerError::GuardrailViolation(format!(
                                    "stage target {} VUs exceeds max_concurrency guardrail {max_c}",
                                    stage.target
                                )));
                            }
                        }
                    }
                }
            }
            LoadModel::CapacityRamp { max_rps, .. } => {
                if let Some(max_r) = self.max_rate
                    && *max_rps > max_r
                {
                    return Err(CelerError::GuardrailViolation(format!(
                        "ramp max_rps {max_rps} exceeds max_rate guardrail {max_r}"
                    )));
                }
            }
        }

        Ok(())
    }

    /// Validates a URL's host against `allow_hosts` before DNS resolution.
    pub fn validate_url(&self, url: &Url) -> Result<(), CelerError> {
        if self.deny_all {
            return Err(CelerError::GuardrailViolation(
                "all hosts are denied by intersected --allow-host guardrails".into(),
            ));
        }
        if self.allow_hosts.is_empty() {
            return Ok(());
        }
        let host = url.host_str().ok_or_else(|| {
            CelerError::GuardrailViolation(format!("target URL '{url}' has no host"))
        })?;
        // Strip IPv6 brackets if present
        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        if self
            .allow_hosts
            .iter()
            .any(|pat| pattern_matches_host(pat, clean_host))
        {
            Ok(())
        } else {
            Err(CelerError::GuardrailViolation(format!(
                "host '{clean_host}' is not permitted by --allow-host ({:?})",
                self.allow_hosts
            )))
        }
    }

    /// Validates a resolved IP address pre-connect (DNS rebinding defense).
    pub fn validate_resolved_ip(&self, ip: IpAddr) -> Result<(), CelerError> {
        if self.deny_all {
            return Err(CelerError::GuardrailViolation(format!(
                "resolved IP '{ip}' is denied by intersected --allow-host guardrails"
            )));
        }
        if self.allow_hosts.is_empty() {
            return Ok(());
        }
        // Only enforce IP-level check if at least one CIDR or IP literal is in allow_hosts.
        let has_ip_or_cidr = self.allow_hosts.iter().any(|p| {
            p.contains('/') || p.parse::<IpAddr>().is_ok() || p.eq_ignore_ascii_case("localhost")
        });
        if !has_ip_or_cidr {
            return Ok(());
        }
        let ip_str = ip.to_string();
        let allowed = self.allow_hosts.iter().any(|pat| {
            if pat.eq_ignore_ascii_case("localhost") {
                return ip.is_loopback();
            }
            if let Ok(pat_ip) = pat.parse::<IpAddr>() {
                return pat_ip == ip;
            }
            if let Some(matched) = cidr_matches(pat, ip) {
                return matched;
            }
            pattern_matches_host(pat, &ip_str)
        });
        if allowed {
            Ok(())
        } else {
            Err(CelerError::GuardrailViolation(format!(
                "resolved IP '{ip}' is not permitted by --allow-host ({:?})",
                self.allow_hosts
            )))
        }
    }
}

/// Glob & CIDR matching helper for `--allow-host`.
pub fn pattern_matches_host(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim();
    let h = host.trim();
    if pat.eq_ignore_ascii_case(h) {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>()
        && let Some(matched) = cidr_matches(pat, ip)
    {
        return matched;
    }
    if cidr_contains_cidr(pat, h).unwrap_or(false) {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        let dot_pos = h.len().checked_sub(suffix.len() + 1);
        return dot_pos.is_some_and(|idx| {
            h.as_bytes()[idx] == b'.' && h[idx + 1..].eq_ignore_ascii_case(suffix)
        });
    }
    false
}

fn cidr_matches(cidr: &str, ip: IpAddr) -> Option<bool> {
    let (net_str, prefix_str) = cidr.split_once('/')?;
    let prefix: u32 = prefix_str.parse().ok()?;
    match (net_str.parse::<IpAddr>().ok()?, ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            Some((u32::from(net) & mask) == (u32::from(addr) & mask))
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            Some((u128::from(net) & mask) == (u128::from(addr) & mask))
        }
        (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => Some(false),
        _ => None,
    }
}

/// Returns `Some(true)` if `outer` and `inner` are same-family CIDRs where `outer` contains
/// every address in `inner` (`outer_prefix <= inner_prefix` and masked network prefixes match).
fn cidr_contains_cidr(outer: &str, inner: &str) -> Option<bool> {
    let (outer_net_str, outer_prefix_str) = outer.split_once('/')?;
    let (inner_net_str, inner_prefix_str) = inner.split_once('/')?;
    let outer_prefix: u32 = outer_prefix_str.parse().ok()?;
    let inner_prefix: u32 = inner_prefix_str.parse().ok()?;
    match (
        outer_net_str.parse::<IpAddr>().ok()?,
        inner_net_str.parse::<IpAddr>().ok()?,
    ) {
        (IpAddr::V4(o_net), IpAddr::V4(i_net)) if outer_prefix <= 32 && inner_prefix <= 32 => {
            if outer_prefix > inner_prefix {
                return Some(false);
            }
            let mask = if outer_prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - outer_prefix)
            };
            Some((u32::from(o_net) & mask) == (u32::from(i_net) & mask))
        }
        (IpAddr::V6(o_net), IpAddr::V6(i_net)) if outer_prefix <= 128 && inner_prefix <= 128 => {
            if outer_prefix > inner_prefix {
                return Some(false);
            }
            let mask = if outer_prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - outer_prefix)
            };
            Some((u128::from(o_net) & mask) == (u128::from(i_net) & mask))
        }
        (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => Some(false),
        _ => None,
    }
}

/// Suppress unused import warnings on Ipv4Addr/Ipv6Addr while keeping conversions clear.
const _: fn(Ipv4Addr) -> u32 = u32::from;
const _: fn(Ipv6Addr) -> u128 = u128::from;

/// Automatic secret redaction for sensitive headers.
pub fn redact_header_value(name: &str, value: &str, redact: bool) -> String {
    if !redact {
        return value.to_string();
    }
    const SENSITIVE_HEADERS: &[&str] = &[
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
    ];
    if SENSITIVE_HEADERS
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
    {
        "[REDACTED]".to_string()
    } else {
        value.to_string()
    }
}

/// Redacts embedded URL credentials and sensitive query parameters (`token`, `api_key`, `secret`, `password`, `sig`).
pub fn redact_url(url: &Url, redact: bool) -> String {
    if !redact {
        return url.to_string();
    }
    const SENSITIVE_PARAMS: &[&str] = &["token", "api_key", "secret", "password", "sig"];
    let has_auth = !url.username().is_empty() || url.password().is_some();
    let has_sensitive_query = url.query().is_some()
        && url
            .query_pairs()
            .any(|(k, _)| SENSITIVE_PARAMS.iter().any(|p| k.eq_ignore_ascii_case(p)));
    if !has_auth && !has_sensitive_query {
        return url.to_string();
    }

    let mut cloned = url.clone();
    if has_auth {
        if !cloned.username().is_empty() {
            let _ = cloned.set_username("REDACTED");
        }
        if cloned.password().is_some() {
            let _ = cloned.set_password(Some("REDACTED"));
        }
    }
    if has_sensitive_query {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| {
                if SENSITIVE_PARAMS.iter().any(|p| k.eq_ignore_ascii_case(p)) {
                    (k.into_owned(), "[REDACTED]".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        let mut qp = cloned.query_pairs_mut();
        qp.clear();
        for (k, v) in &pairs {
            qp.append_pair(k, v);
        }
    }
    cloned.to_string()
}

/// SLO / Threshold rule parsed from `--fail-if "<metric> <op> <value>"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdRule {
    pub raw_expr: String,
    pub metric: ThresholdMetric,
    pub op: ThresholdOp,
    pub value: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThresholdMetric {
    Min,
    Mean,
    Stddev,
    P50,
    P75,
    P90,
    P95,
    P99,
    P99_9,
    P99_99,
    P99_999,
    Max,
    RawP99,
    CoP99,
    Rps,
    ErrorRate,
    Errors,
    Status2xxRate,
    Status5xx,
    AssertionFailures,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThresholdOp {
    Gt,
    Gte,
    Lt,
    Lte,
    Eq,
    Ne,
}

impl ThresholdRule {
    /// Parses expressions like `"p99 > 250ms"`, `"error_rate > 1%"`, `"rps < 1000"`.
    pub fn parse(expr: &str) -> Result<Self, CelerError> {
        let tokens: Vec<&str> = expr.split_whitespace().collect();
        if tokens.len() != 3 {
            return Err(CelerError::ParseError(format!(
                "invalid --fail-if expression '{expr}'; expected '<metric> <op> <value>' (e.g. 'p99 > 250ms')"
            )));
        }

        let metric = match tokens[0] {
            "min" => ThresholdMetric::Min,
            "mean" => ThresholdMetric::Mean,
            "stddev" => ThresholdMetric::Stddev,
            "p50" => ThresholdMetric::P50,
            "p75" => ThresholdMetric::P75,
            "p90" => ThresholdMetric::P90,
            "p95" => ThresholdMetric::P95,
            "p99" => ThresholdMetric::P99,
            "p99.9" => ThresholdMetric::P99_9,
            "p99.99" => ThresholdMetric::P99_99,
            "p99.999" => ThresholdMetric::P99_999,
            "max" => ThresholdMetric::Max,
            "raw.p99" => ThresholdMetric::RawP99,
            "co.p99" => ThresholdMetric::CoP99,
            "rps" => ThresholdMetric::Rps,
            "error_rate" => ThresholdMetric::ErrorRate,
            "errors" => ThresholdMetric::Errors,
            "status_2xx_rate" => ThresholdMetric::Status2xxRate,
            "status_5xx" => ThresholdMetric::Status5xx,
            "assertion_failures" => ThresholdMetric::AssertionFailures,
            other => {
                return Err(CelerError::ParseError(format!(
                    "unknown threshold metric '{other}' in '{expr}'"
                )));
            }
        };

        let op = match tokens[1] {
            ">" => ThresholdOp::Gt,
            ">=" => ThresholdOp::Gte,
            "<" => ThresholdOp::Lt,
            "<=" => ThresholdOp::Lte,
            "==" => ThresholdOp::Eq,
            "!=" => ThresholdOp::Ne,
            other => {
                return Err(CelerError::ParseError(format!(
                    "unknown operator '{other}' in '{expr}'"
                )));
            }
        };

        let raw_val = tokens[2];
        let value = if let Some(pct) = raw_val.strip_suffix('%') {
            let v: f64 = pct.parse().map_err(|e| {
                CelerError::ParseError(format!("invalid percentage '{raw_val}': {e}"))
            })?;
            v / 100.0
        } else if raw_val.ends_with("ns")
            || raw_val.ends_with("us")
            || raw_val.ends_with("µs")
            || raw_val.ends_with("ms")
            || raw_val.ends_with('s')
            || raw_val.ends_with('m')
            || raw_val.ends_with('h')
        {
            let dur = humantime::parse_duration(raw_val).map_err(|e| {
                CelerError::ParseError(format!("invalid duration '{raw_val}': {e}"))
            })?;
            dur.as_secs_f64() * 1_000.0 // latency metrics are evaluated in ms
        } else {
            raw_val.parse::<f64>().map_err(|e| {
                CelerError::ParseError(format!("invalid numeric value '{raw_val}': {e}"))
            })?
        };

        if !value.is_finite() {
            return Err(CelerError::ParseError(format!(
                "threshold value must be finite in '{expr}'"
            )));
        }

        Ok(Self {
            raw_expr: expr.to_string(),
            metric,
            op,
            value,
        })
    }

    /// Returns true if the failure condition triggers (i.e. the gate FAILS).
    pub fn is_triggered(&self, observed: f64) -> bool {
        match self.op {
            ThresholdOp::Gt => observed > self.value,
            ThresholdOp::Gte => observed >= self.value,
            ThresholdOp::Lt => observed < self.value,
            ThresholdOp::Lte => observed <= self.value,
            ThresholdOp::Eq => (observed - self.value).abs() < f64::EPSILON,
            ThresholdOp::Ne => (observed - self.value).abs() >= f64::EPSILON,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ThresholdEvaluation {
    pub expression: String,
    pub observed: f64,
    pub threshold: f64,
    pub passed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct Verdict {
    pub passed: bool,
    pub exit_code: i32,
    pub summary: String,
    pub bottleneck_hint: Option<String>,
    pub generator_saturated: bool,
    pub saturation_reasons: Vec<String>,
    pub threshold_results: Vec<ThresholdEvaluation>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_host_glob_and_cidr() {
        let g = Guardrails {
            allow_hosts: vec![
                "localhost".into(),
                "127.0.0.0/8".into(),
                "*.staging.internal".into(),
            ],
            ..Default::default()
        };
        assert!(
            g.validate_url(&Url::parse("http://localhost:8080/").unwrap())
                .is_ok()
        );
        assert!(
            g.validate_url(&Url::parse("http://127.0.0.42/test").unwrap())
                .is_ok()
        );
        assert!(
            g.validate_url(&Url::parse("https://api.staging.internal/v1").unwrap())
                .is_ok()
        );
        assert!(
            g.validate_url(&Url::parse("https://evil.example.com/").unwrap())
                .is_err()
        );
    }

    #[test]
    fn secret_redaction_masks_headers_and_query() {
        assert_eq!(
            redact_header_value("Authorization", "Bearer secret123", true),
            "[REDACTED]"
        );
        assert_eq!(
            redact_header_value("Content-Type", "application/json", true),
            "application/json"
        );
        let url = Url::parse("https://api.example.com/v1?api_key=abc&page=2").unwrap();
        let redacted = redact_url(&url, true);
        assert!(!redacted.contains("abc"));
        assert!(redacted.contains("page=2"));
    }

    #[test]
    fn threshold_parsing_and_trigger() {
        let rule = ThresholdRule::parse("p99 > 250ms").unwrap();
        assert!(!rule.is_triggered(120.0));
        assert!(rule.is_triggered(300.0));

        let err_rule = ThresholdRule::parse("error_rate > 1%").unwrap();
        assert!(!err_rule.is_triggered(0.005));
        assert!(err_rule.is_triggered(0.02));
    }

    #[test]
    fn tighten_with_nested_cidr_keeps_narrower_subnet() {
        let mut broad = Guardrails {
            allow_hosts: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        let narrow = Guardrails {
            allow_hosts: vec!["10.1.0.0/16".into()],
            ..Default::default()
        };
        broad.tighten_with(&narrow);
        assert!(!broad.deny_all);
        assert_eq!(broad.allow_hosts, vec!["10.1.0.0/16".to_string()]);
        assert!(
            broad
                .validate_url(&Url::parse("http://10.1.2.3/").unwrap())
                .is_ok()
        );
        assert!(
            broad
                .validate_url(&Url::parse("http://10.2.0.1/").unwrap())
                .is_err()
        );

        // Symmetric order: narrow tightened with broad also keeps narrow.
        let mut narrow2 = Guardrails {
            allow_hosts: vec!["10.1.0.0/16".into()],
            ..Default::default()
        };
        let broad2 = Guardrails {
            allow_hosts: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        narrow2.tighten_with(&broad2);
        assert!(!narrow2.deny_all);
        assert_eq!(narrow2.allow_hosts, vec!["10.1.0.0/16".to_string()]);

        // Disjoint CIDRs still fail closed with deny_all.
        let mut disjoint = Guardrails {
            allow_hosts: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        disjoint.tighten_with(&Guardrails {
            allow_hosts: vec!["192.168.0.0/16".into()],
            ..Default::default()
        });
        assert!(disjoint.deny_all);
    }
}
