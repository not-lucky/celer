use bytes::Bytes;
use celer_core::{
    CelerError, CompiledRequest, ReplayPlan, ScenarioPlan, ScenarioStep, WeightedScenario,
    build_http1_wire_request,
};
use chrono::DateTime;
use regex::Regex;
use std::io::{BufRead, BufReader, Read};
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;

/// A single timestamped request parsed from an Nginx, Apache, or JSON access log.
#[derive(Debug, Clone)]
pub struct ReplayEntry {
    pub offset: Duration,
    pub method: String,
    pub url: Url,
}

/// Complete parsed access-log replay schedule scaled by `1.0 / speed`.
#[derive(Debug, Clone)]
pub struct ParsedReplay {
    pub plan: ScenarioPlan,
    pub entries: Vec<ReplayEntry>,
    pub speed: f64,
}

/// Parses Nginx Combined, Apache Common/Combined, or JSON access logs into a `ParsedReplay`.
pub fn parse_access_log<R: Read>(
    reader: R,
    base_url: &Url,
    speed: f64,
    filter_method: Option<&str>,
    keep_alive: bool,
) -> Result<ParsedReplay, CelerError> {
    if !speed.is_finite() || speed <= 0.0 {
        return Err(CelerError::InvalidConfig(format!(
            "--speed must be positive, got {speed}"
        )));
    }
    let method_filter = filter_method.map(|m| m.trim().to_ascii_uppercase());

    let mut raw_entries: Vec<(Option<i64>, String, String)> = Vec::new();
    for line_res in BufReader::new(reader).lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parsed = if trimmed.starts_with('{') {
            parse_json_log_line(trimmed)
        } else {
            parse_clf_log_line(trimmed)
        };
        if let Some((ts_ms, method, path)) = parsed {
            if let Some(ref fm) = method_filter
                && !method.eq_ignore_ascii_case(fm)
            {
                continue;
            }
            raw_entries.push((ts_ms, method, path));
        }
    }

    if raw_entries.is_empty() {
        return Err(CelerError::ParseError(
            "access log contained zero matching HTTP entries".into(),
        ));
    }

    let first_ts_ms = raw_entries.iter().find_map(|(ts, _, _)| *ts);
    let mut entries = Vec::with_capacity(raw_entries.len());
    let mut steps = Vec::with_capacity(raw_entries.len());

    for (idx, (ts_ms, method_str, path)) in raw_entries.into_iter().enumerate() {
        let full_url = if path.starts_with("http://") || path.starts_with("https://") {
            Url::parse(&path)
        } else {
            base_url.join(&path)
        }
        .map_err(|e| CelerError::ParseError(format!("invalid log path '{path}': {e}")))?;

        let offset_ms = match (first_ts_ms, ts_ms) {
            (Some(t0), Some(t)) => ((t.saturating_sub(t0)) as f64 / speed).max(0.0),
            _ => 0.0,
        };
        let offset = Duration::from_secs_f64(offset_ms / 1_000.0);

        let method = http::Method::from_bytes(method_str.as_bytes()).map_err(|e| {
            CelerError::ParseError(format!(
                "invalid HTTP method '{method_str}' in access log: {e}"
            ))
        })?;
        let wire = build_http1_wire_request(&method, &full_url, &[], &[], keep_alive)?;

        steps.push(ScenarioStep {
            name: format!("replay_{}_{}", idx + 1, method_str),
            method: method_str.clone(),
            url: full_url.clone(),
            url_template: None,
            headers: Vec::new(),
            body: Bytes::new(),
            compiled: CompiledRequest::StaticWire(wire),
            think_time: None,
            captures: Vec::new(),
            assertions: Vec::new(),
        });
        entries.push(ReplayEntry {
            offset,
            method: method_str,
            url: full_url,
        });
    }

    let entry_count = entries.len();
    let plan = ScenarioPlan {
        name: format!("replay ({entry_count} entries @ {speed}x)"),
        base_url: Some(base_url.clone()),
        feeders: Vec::new(),
        scenarios: vec![WeightedScenario {
            name: "replay".to_string(),
            weight: 1.0,
            steps,
        }],
        replay_schedule: Some(ReplayPlan { speed, entry_count }),
        lua_script: None,
    };

    Ok(ParsedReplay {
        plan,
        entries,
        speed,
    })
}

/// Parses Nginx Combined / Apache Common & Combined log lines:
/// `127.0.0.1 - - [10/Oct/2026:13:55:36 +0000] "GET /api/items?page=1 HTTP/1.1" 200 1024 ...`
fn parse_clf_log_line(line: &str) -> Option<(Option<i64>, String, String)> {
    static CLF_RE: OnceLock<Regex> = OnceLock::new();
    let re = CLF_RE.get_or_init(|| {
        Regex::new(r#"\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)\s+HTTP/[0-9.]+""#)
            .expect("valid CLF regex")
    });
    let caps = re.captures(line)?;
    let ts_str = caps.get(1)?.as_str();
    let method = caps.get(2)?.as_str().to_string();
    let path = caps.get(3)?.as_str().to_string();

    let ts_ms = DateTime::parse_from_str(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        .ok()
        .map(|dt| dt.timestamp_millis());
    Some((ts_ms, method, path))
}

/// Parses JSON access log lines (`{"timestamp": "...", "method": "GET", "path": "/v1/items"}`).
fn parse_json_log_line(line: &str) -> Option<(Option<i64>, String, String)> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let method = v
        .get("method")
        .or_else(|| v.get("request_method"))
        .and_then(|m| m.as_str())?
        .to_ascii_uppercase();
    let path = v
        .get("path")
        .or_else(|| v.get("uri"))
        .or_else(|| v.get("request_uri"))
        .or_else(|| v.get("url"))
        .and_then(|p| p.as_str())?
        .to_string();

    let ts_ms = v
        .get("timestamp")
        .or_else(|| v.get("time"))
        .or_else(|| v.get("ts"))
        .and_then(|t| {
            if let Some(s) = t.as_str() {
                DateTime::parse_from_rfc3339(s)
                    .ok()
                    .map(|dt| dt.timestamp_millis())
            } else if let Some(f) = t.as_f64() {
                if f > 1e12 {
                    Some(f as i64)
                } else {
                    Some((f * 1000.0) as i64)
                }
            } else {
                None
            }
        });
    Some((ts_ms, method, path))
}
