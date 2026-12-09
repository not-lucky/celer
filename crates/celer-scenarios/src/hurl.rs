use crate::template::{VarTable, compile_template, has_placeholders};
use crate::yaml_workflow::sanitize_template_url;
use bytes::Bytes;
use celer_core::{
    AssertionRule, CaptureRule, CelerError, CompiledRequest, ScenarioPlan, ScenarioStep,
    WeightedScenario, build_http1_wire_request,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    HeadersOrBody,
    Body,
    Captures,
    Asserts,
}

/// Parses a plain-text `.hurl`-style chained HTTP spec into a multi-step `ScenarioPlan`.
///
/// Example:
/// ```text
/// POST https://api.staging.internal/auth/login
/// Content-Type: application/json
/// {"email": "{{ user.email }}"}
/// HTTP 200
/// [Captures]
/// token: jsonpath "$.access_token"
/// [Asserts]
/// duration < 150
/// jsonpath "$.status" == "ok"
/// ```
pub fn parse_hurl_spec(
    contents: &str,
    keep_alive: bool,
) -> Result<(ScenarioPlan, VarTable), CelerError> {
    let mut vars = VarTable::new();
    let mut steps = Vec::new();

    let mut cur_method: Option<String> = None;
    let mut cur_url: Option<String> = None;
    let mut cur_headers: Vec<(String, String)> = Vec::new();
    let mut cur_body_lines: Vec<String> = Vec::new();
    let mut cur_captures: Vec<CaptureRule> = Vec::new();
    let mut cur_assertions: Vec<AssertionRule> = Vec::new();
    let mut section = Section::HeadersOrBody;

    let flush_step = |steps: &mut Vec<ScenarioStep>,
                      vars: &mut VarTable,
                      method: &mut Option<String>,
                      url: &mut Option<String>,
                      headers: &mut Vec<(String, String)>,
                      body_lines: &mut Vec<String>,
                      captures: &mut Vec<CaptureRule>,
                      assertions: &mut Vec<AssertionRule>|
     -> Result<(), CelerError> {
        let (Some(m_str), Some(u_str)) = (method.take(), url.take()) else {
            return Ok(());
        };
        let hdrs = std::mem::take(headers);
        let body_str = std::mem::take(body_lines).join("\n").trim().to_string();
        let caps = std::mem::take(captures);
        let asserts = std::mem::take(assertions);

        let http_method = http::Method::from_bytes(m_str.as_bytes()).map_err(|e| {
            CelerError::ParseError(format!("invalid HTTP method '{m_str}' in .hurl spec: {e}"))
        })?;
        let safe_url = sanitize_template_url(&u_str)?;
        let url_template = has_placeholders(&u_str).then_some(u_str.clone());

        let is_dynamic = url_template.is_some()
            || has_placeholders(&body_str)
            || hdrs
                .iter()
                .any(|(k, v)| has_placeholders(k) || has_placeholders(v));

        let compiled = if is_dynamic {
            let mut wire_template = format!("{m_str} {u_str}\n");
            for (k, v) in &hdrs {
                wire_template.push_str(k);
                wire_template.push_str(": ");
                wire_template.push_str(v);
                wire_template.push('\n');
            }
            wire_template.push('\n');
            wire_template.push_str(&body_str);
            CompiledRequest::BytecodeTemplate(compile_template(&wire_template, vars))
        } else {
            let wire = build_http1_wire_request(
                &http_method,
                &safe_url,
                &hdrs,
                body_str.as_bytes(),
                keep_alive,
            )?;
            CompiledRequest::StaticWire(wire)
        };

        let idx = steps.len() + 1;
        steps.push(ScenarioStep {
            name: format!("hurl_step_{idx}_{m_str}"),
            method: m_str,
            url: safe_url,
            url_template,
            headers: hdrs,
            body: Bytes::from(body_str.into_bytes()),
            compiled,
            think_time: None,
            captures: caps,
            assertions: asserts,
        });
        Ok(())
    };

    for raw_line in contents.lines() {
        let trimmed = raw_line.trim();
        if section != Section::Body && trimmed.starts_with('#') {
            continue;
        }

        // Start of a new request entry: `<HTTP_METHOD> http(s)://...`
        if let Some((m, u)) = try_parse_request_line(trimmed) {
            flush_step(
                &mut steps,
                &mut vars,
                &mut cur_method,
                &mut cur_url,
                &mut cur_headers,
                &mut cur_body_lines,
                &mut cur_captures,
                &mut cur_assertions,
            )?;
            cur_method = Some(m);
            cur_url = Some(u);
            section = Section::HeadersOrBody;
            continue;
        }

        if cur_method.is_none() {
            continue;
        }

        if let Some(status_rest) = trimmed
            .strip_prefix("HTTP ")
            .or_else(|| trimmed.strip_prefix("HTTP/1.0 "))
            .or_else(|| trimmed.strip_prefix("HTTP/1.1 "))
            .or_else(|| trimmed.strip_prefix("HTTP/2 "))
            .or_else(|| trimmed.strip_prefix("HTTP/3 "))
        {
            let code_str = status_rest.split_whitespace().last().unwrap_or("").trim();
            if let Ok(code) = code_str.parse::<u16>() {
                cur_assertions.push(AssertionRule {
                    expr: format!("status == {code}"),
                });
            }
            section = Section::Asserts;
            continue;
        }

        if trimmed.eq_ignore_ascii_case("[Captures]") {
            section = Section::Captures;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("[Asserts]") {
            section = Section::Asserts;
            continue;
        }

        match section {
            Section::HeadersOrBody => {
                if trimmed.is_empty() {
                    section = Section::Body;
                } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    section = Section::Body;
                    cur_body_lines.push(raw_line.to_string());
                } else if let Some((k, v)) = trimmed.split_once(':')
                    && !k.contains(' ')
                {
                    cur_headers.push((k.trim().to_string(), v.trim().to_string()));
                } else {
                    section = Section::Body;
                    cur_body_lines.push(raw_line.to_string());
                }
            }
            Section::Body => {
                if !trimmed.is_empty() || !cur_body_lines.is_empty() {
                    cur_body_lines.push(raw_line.to_string());
                }
            }
            Section::Captures => {
                if trimmed.is_empty() {
                    continue;
                }
                if let Some((name, raw_expr)) = trimmed.split_once(':') {
                    let cap_name = name.trim().to_string();
                    vars.intern(&cap_name);
                    let normalized = normalize_hurl_capture(raw_expr.trim());
                    cur_captures.push(CaptureRule {
                        name: cap_name,
                        expr: normalized,
                    });
                }
            }
            Section::Asserts => {
                if trimmed.is_empty() {
                    continue;
                }
                cur_assertions.push(AssertionRule {
                    expr: trimmed.to_string(),
                });
            }
        }
    }

    flush_step(
        &mut steps,
        &mut vars,
        &mut cur_method,
        &mut cur_url,
        &mut cur_headers,
        &mut cur_body_lines,
        &mut cur_captures,
        &mut cur_assertions,
    )?;

    if steps.is_empty() {
        return Err(CelerError::ParseError(
            ".hurl spec contained zero HTTP requests".into(),
        ));
    }

    let base_url = Some(steps[0].url.clone());
    let plan = ScenarioPlan {
        name: format!("hurl ({} steps)", steps.len()),
        base_url,
        feeders: Vec::new(),
        scenarios: vec![WeightedScenario {
            name: "hurl".to_string(),
            weight: 1.0,
            steps,
        }],
        replay_schedule: None,
        lua_script: None,
    };
    Ok((plan, vars))
}

fn try_parse_request_line(line: &str) -> Option<(String, String)> {
    const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    let (first, rest) = line.split_once(char::is_whitespace)?;
    let upper = first.trim().to_ascii_uppercase();
    let url = rest.trim();
    if METHODS.contains(&upper.as_str())
        && (url.starts_with("http://") || url.starts_with("https://"))
    {
        Some((upper, url.to_string()))
    } else {
        None
    }
}

/// Converts `.hurl` capture syntax (`jsonpath "$.access_token"`, `header "X-Token"`,
/// `regex "id=(\d+)"`) into canonical `jsonpath:$.access_token` form.
fn normalize_hurl_capture(raw: &str) -> String {
    for prefix in ["jsonpath", "regex", "header", "xpath"] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            let trimmed = rest.trim();
            if trimmed.starts_with(':') {
                return raw.to_string();
            }
            let unquoted = trimmed.trim_matches('"').trim_matches('\'');
            return format!("{prefix}:{unquoted}");
        }
    }
    raw.to_string()
}
