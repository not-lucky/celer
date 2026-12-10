use bytes::Bytes;
use celer_core::{
    CelerError, CompiledRequest, ScenarioPlan, ScenarioStep, WeightedScenario,
    build_http1_wire_request,
};
use std::io::{BufRead, BufReader, Read};
use url::Url;

/// Ordering for Siege URL list files (`-f urls.txt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlOrder {
    Sequential,
    Random,
}

/// Parses a Vegeta targets stream (`METHOD URL`, optional `Header: Value`, optional `@body_file`,
/// separated by blank lines) into a weighted `ScenarioPlan`.
pub fn parse_vegeta_targets<R: Read>(
    reader: R,
    keep_alive: bool,
) -> Result<ScenarioPlan, CelerError> {
    let buf = BufReader::new(reader);
    let mut scenarios = Vec::new();
    let mut current_method: Option<http::Method> = None;
    let mut current_url: Option<Url> = None;
    let mut current_headers: Vec<(String, String)> = Vec::new();
    let mut current_body = Bytes::new();

    let flush = |scenarios: &mut Vec<WeightedScenario>,
                 method: &mut Option<http::Method>,
                 url: &mut Option<Url>,
                 headers: &mut Vec<(String, String)>,
                 body: &mut Bytes|
     -> Result<(), CelerError> {
        if let (Some(m), Some(u)) = (method.take(), url.take()) {
            let hdrs = std::mem::take(headers);
            let b = std::mem::take(body);
            let wire = build_http1_wire_request(&m, &u, &hdrs, &b, keep_alive)?;
            let name = format!("{} {}", m.as_str(), u.path());
            scenarios.push(WeightedScenario {
                name: name.clone(),
                weight: 1.0,
                steps: vec![ScenarioStep {
                    name,
                    method: m.as_str().to_string(),
                    url: u,
                    url_template: None,
                    headers: hdrs,
                    body: b,
                    compiled: CompiledRequest::StaticWire(wire),
                    think_time: None,
                    captures: Vec::new(),
                    assertions: Vec::new(),
                }],
            });
        }
        Ok(())
    };

    for (line_no, line_res) in buf.lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(
                &mut scenarios,
                &mut current_method,
                &mut current_url,
                &mut current_headers,
                &mut current_body,
            )?;
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }

        if current_method.is_none() {
            let (m_str, u_str) = trimmed.split_once(char::is_whitespace).ok_or_else(|| {
                CelerError::ParseError(format!(
                    "invalid Vegeta target at line {}: expected '<METHOD> <URL>'",
                    line_no + 1
                ))
            })?;
            let m = http::Method::from_bytes(m_str.trim().as_bytes()).map_err(|e| {
                CelerError::ParseError(format!("invalid method at line {}: {e}", line_no + 1))
            })?;
            let u = Url::parse(u_str.trim()).map_err(|e| {
                CelerError::ParseError(format!("invalid URL at line {}: {e}", line_no + 1))
            })?;
            current_method = Some(m);
            current_url = Some(u);
        } else if let Some(path) = trimmed.strip_prefix('@') {
            let bytes = std::fs::read(path.trim()).map_err(|e| {
                CelerError::InvalidConfig(format!(
                    "failed to read Vegeta body file '@{}': {e}",
                    path.trim()
                ))
            })?;
            current_body = Bytes::from(bytes);
        } else if let Some((k, v)) = trimmed.split_once(':') {
            current_headers.push((k.trim().to_string(), v.trim().to_string()));
        } else {
            return Err(CelerError::ParseError(format!(
                "unexpected line {} in Vegeta targets: '{trimmed}'",
                line_no + 1
            )));
        }
    }

    flush(
        &mut scenarios,
        &mut current_method,
        &mut current_url,
        &mut current_headers,
        &mut current_body,
    )?;

    if scenarios.is_empty() {
        return Err(CelerError::ParseError(
            "Vegeta targets input contained zero targets".into(),
        ));
    }

    let base_url = scenarios
        .first()
        .and_then(|s| s.steps.first())
        .map(|st| st.url.clone());
    Ok(ScenarioPlan {
        name: format!("vegeta ({} targets)", scenarios.len()),
        base_url,
        feeders: Vec::new(),
        scenarios,
        replay_schedule: None,
        lua_script: None,
    })
}

/// Parses a Siege-style URL list (one URL per line, ignoring `#` comments) into a `ScenarioPlan`.
pub fn parse_siege_urls<R: Read>(
    reader: R,
    order: UrlOrder,
    keep_alive: bool,
) -> Result<ScenarioPlan, CelerError> {
    let mut urls = Vec::new();
    for (line_no, line_res) in BufReader::new(reader).lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let url = Url::parse(trimmed).map_err(|e| {
            CelerError::ParseError(format!("invalid URL at line {}: {e}", line_no + 1))
        })?;
        urls.push(url);
    }
    if urls.is_empty() {
        return Err(CelerError::ParseError(
            "URLs file contained zero valid URLs".into(),
        ));
    }

    let base_url = Some(urls[0].clone());
    match order {
        UrlOrder::Random => {
            // Each URL is an equally-weighted scenario sampled via O(1) Vose Alias Table.
            let mut scenarios = Vec::with_capacity(urls.len());
            for u in urls {
                let wire = build_http1_wire_request(&http::Method::GET, &u, &[], &[], keep_alive)?;
                let name = format!("GET {}", u.path());
                scenarios.push(WeightedScenario {
                    name: name.clone(),
                    weight: 1.0,
                    steps: vec![ScenarioStep {
                        name,
                        method: "GET".to_string(),
                        url: u,
                        url_template: None,
                        headers: Vec::new(),
                        body: Bytes::new(),
                        compiled: CompiledRequest::StaticWire(wire),
                        think_time: None,
                        captures: Vec::new(),
                        assertions: Vec::new(),
                    }],
                });
            }
            Ok(ScenarioPlan {
                name: format!("urls-random ({} urls)", scenarios.len()),
                base_url,
                feeders: Vec::new(),
                scenarios,
                replay_schedule: None,
                lua_script: None,
            })
        }
        UrlOrder::Sequential => {
            // All URLs form sequential steps within a single scenario iteration.
            let mut steps = Vec::with_capacity(urls.len());
            for u in urls {
                let wire = build_http1_wire_request(&http::Method::GET, &u, &[], &[], keep_alive)?;
                let name = format!("GET {}", u.path());
                steps.push(ScenarioStep {
                    name,
                    method: "GET".to_string(),
                    url: u,
                    url_template: None,
                    headers: Vec::new(),
                    body: Bytes::new(),
                    compiled: CompiledRequest::StaticWire(wire),
                    think_time: None,
                    captures: Vec::new(),
                    assertions: Vec::new(),
                });
            }
            Ok(ScenarioPlan {
                name: format!("urls-sequential ({} urls)", steps.len()),
                base_url,
                feeders: Vec::new(),
                scenarios: vec![WeightedScenario {
                    name: "sequential".to_string(),
                    weight: 1.0,
                    steps,
                }],
                replay_schedule: None,
                lua_script: None,
            })
        }
    }
}
