use crate::template::{VarTable, compile_template, has_placeholders};
use bytes::Bytes;
use celer_core::{
    AssertionRule, CaptureRule, CelerError, CompiledRequest, DataFeeder, LoadStage, ScenarioPlan,
    ScenarioStep, StageInterpolation, ThinkTime, WeightedScenario, build_http1_wire_request,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use url::Url;

/// Result of compiling a YAML workflow file.
#[derive(Debug, Clone)]
pub struct LoadedWorkflow {
    pub plan: ScenarioPlan,
    pub stages: Vec<LoadStage>,
    pub var_table: VarTable,
}

#[derive(Debug, Deserialize)]
struct YamlWorkflowDoc {
    #[serde(default = "default_workflow_name")]
    name: String,
    base_url: Option<String>,
    feed: Option<YamlFeed>,
    #[serde(default)]
    feeders: Vec<YamlFeed>,
    #[serde(default)]
    stages: Vec<YamlStage>,
    #[serde(default)]
    steps: Vec<YamlStep>,
    #[serde(default)]
    scenarios: Vec<YamlScenario>,
}

fn default_workflow_name() -> String {
    "yaml-workflow".to_string()
}

#[derive(Debug, Deserialize)]
struct YamlFeed {
    #[serde(default = "default_feed_name")]
    name: String,
    file: String,
    #[serde(default = "default_feed_strategy")]
    strategy: String,
}

fn default_feed_name() -> String {
    "user".to_string()
}

fn default_feed_strategy() -> String {
    "round_robin".to_string()
}

#[derive(Debug, Deserialize)]
struct YamlStage {
    duration: String,
    #[serde(alias = "target")]
    target_rps: f64,
    #[serde(default)]
    interpolation: Option<String>,
}

#[derive(Debug, Deserialize)]
struct YamlScenario {
    name: String,
    #[serde(default = "default_weight")]
    weight: f64,
    steps: Vec<YamlStep>,
}

fn default_weight() -> f64 {
    1.0
}

#[derive(Debug, Deserialize)]
struct YamlStep {
    #[serde(default)]
    name: Option<String>,
    #[serde(default = "default_method")]
    method: String,
    path: Option<String>,
    url: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    body: Option<String>,
    json: Option<serde_json::Value>,
    think_time: Option<String>,
    #[serde(default)]
    capture: BTreeMap<String, String>,
    #[serde(default)]
    assert: Vec<String>,
}

fn default_method() -> String {
    "GET".to_string()
}

/// Parses and compiles a multi-step YAML workflow from a string (resolving relative feeder paths
/// against `base_dir`).
pub fn parse_yaml_workflow(
    contents: &str,
    base_dir: Option<&Path>,
    keep_alive: bool,
) -> Result<LoadedWorkflow, CelerError> {
    let doc: YamlWorkflowDoc = serde_yaml::from_str(contents)
        .map_err(|e| CelerError::ParseError(format!("invalid YAML workflow: {e}")))?;

    let base_url = match &doc.base_url {
        Some(raw) => Some(Url::parse(raw).map_err(|e| {
            CelerError::ParseError(format!("invalid workflow base_url '{raw}': {e}"))
        })?),
        None => None,
    };

    let mut feeders = Vec::new();
    let mut all_yaml_feeds = Vec::new();
    if let Some(f) = doc.feed {
        all_yaml_feeds.push(f);
    }
    all_yaml_feeds.extend(doc.feeders);
    for f in all_yaml_feeds {
        let resolved = match base_dir {
            Some(dir) if Path::new(&f.file).is_relative() => {
                dir.join(&f.file).to_string_lossy().into_owned()
            }
            _ => f.file,
        };
        feeders.push(DataFeeder {
            name: f.name,
            path: resolved,
            strategy: f.strategy,
        });
    }

    let mut stages = Vec::with_capacity(doc.stages.len());
    for st in &doc.stages {
        let dur = humantime::parse_duration(st.duration.trim()).map_err(|e| {
            CelerError::ParseError(format!("invalid stage duration '{}': {e}", st.duration))
        })?;
        if !st.target_rps.is_finite() || st.target_rps < 0.0 {
            return Err(CelerError::ParseError(format!(
                "stage target_rps must be finite and >= 0, got {}",
                st.target_rps
            )));
        }
        let interp = match st
            .interpolation
            .as_deref()
            .unwrap_or("linear")
            .to_ascii_lowercase()
            .as_str()
        {
            "linear" => StageInterpolation::Linear,
            "step" => StageInterpolation::Step,
            other => {
                return Err(CelerError::ParseError(format!(
                    "unknown stage interpolation '{other}'; expected 'linear' or 'step'"
                )));
            }
        };
        stages.push(LoadStage {
            duration: dur,
            target: st.target_rps,
            interpolation: interp,
        });
    }

    let mut vars = VarTable::new();
    let mut scenarios = Vec::new();

    if !doc.scenarios.is_empty() {
        for sc in doc.scenarios {
            if !sc.weight.is_finite() || sc.weight < 0.0 {
                return Err(CelerError::ParseError(format!(
                    "scenario '{}' weight must be finite and >= 0, got {}",
                    sc.name, sc.weight
                )));
            }
            let mut steps = Vec::with_capacity(sc.steps.len());
            for (idx, step) in sc.steps.into_iter().enumerate() {
                steps.push(compile_yaml_step(
                    idx,
                    step,
                    base_url.as_ref(),
                    keep_alive,
                    &mut vars,
                )?);
            }
            scenarios.push(WeightedScenario {
                name: sc.name,
                weight: sc.weight,
                steps,
            });
        }
    } else if !doc.steps.is_empty() {
        let mut steps = Vec::with_capacity(doc.steps.len());
        for (idx, step) in doc.steps.into_iter().enumerate() {
            steps.push(compile_yaml_step(
                idx,
                step,
                base_url.as_ref(),
                keep_alive,
                &mut vars,
            )?);
        }
        scenarios.push(WeightedScenario {
            name: doc.name.clone(),
            weight: 1.0,
            steps,
        });
    } else {
        return Err(CelerError::ParseError(
            "YAML workflow must define at least one step under 'steps:' or 'scenarios:'".into(),
        ));
    }

    let plan = ScenarioPlan {
        name: doc.name,
        base_url,
        feeders,
        scenarios,
        replay_schedule: None,
        lua_script: None,
    };

    Ok(LoadedWorkflow {
        plan,
        stages,
        var_table: vars,
    })
}

fn compile_yaml_step(
    idx: usize,
    step: YamlStep,
    base_url: Option<&Url>,
    keep_alive: bool,
    vars: &mut VarTable,
) -> Result<ScenarioStep, CelerError> {
    let method_str = step.method.to_ascii_uppercase();
    let method = http::Method::from_bytes(method_str.as_bytes()).map_err(|e| {
        CelerError::ParseError(format!(
            "invalid HTTP method '{method_str}' in step {idx}: {e}"
        ))
    })?;

    let raw_target = match (step.url, step.path) {
        (Some(u), _) => u,
        (None, Some(p)) => {
            let base = base_url.ok_or_else(|| {
                CelerError::ParseError(format!(
                    "step {idx} uses relative path '{p}' without top-level 'base_url'"
                ))
            })?;
            let base_trimmed = base.as_str().trim_end_matches('/');
            if p.starts_with('/') || p.starts_with('?') || p.starts_with('#') {
                format!("{base_trimmed}{p}")
            } else {
                format!("{base_trimmed}/{p}")
            }
        }
        (None, None) => {
            return Err(CelerError::ParseError(format!(
                "step {idx} must specify 'url' or 'path'"
            )));
        }
    };

    // Resolve a static placeholder URL for guardrail validation (replacing `{{...}}` with `placeholder`),
    // while retaining the original template string for runtime substitution.
    let url_for_guardrail = sanitize_template_url(&raw_target)?;
    let url_template = has_placeholders(&raw_target).then_some(raw_target.clone());

    let mut headers: Vec<(String, String)> = step.headers.into_iter().collect();
    let body_str = if let Some(json_val) = step.json {
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        serde_json::to_string(&json_val).map_err(|e| {
            CelerError::ParseError(format!("failed to serialize json body in step {idx}: {e}"))
        })?
    } else {
        step.body.unwrap_or_default()
    };

    let is_dynamic = has_placeholders(&raw_target)
        || has_placeholders(&body_str)
        || headers
            .iter()
            .any(|(k, v)| has_placeholders(k) || has_placeholders(v));

    let compiled = if is_dynamic {
        // Compile a template over `raw_target` + headers + body; runtime re-assembles the request.
        let mut wire_template = format!("{method_str} {raw_target}\n");
        for (k, v) in &headers {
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
            &method,
            &url_for_guardrail,
            &headers,
            body_str.as_bytes(),
            keep_alive,
        )?;
        CompiledRequest::StaticWire(wire)
    };

    let think_time = match step.think_time {
        Some(raw) => {
            let d = humantime::parse_duration(raw.trim())
                .map_err(|e| CelerError::ParseError(format!("invalid think_time '{raw}': {e}")))?;
            Some(ThinkTime::fixed(d))
        }
        None => None,
    };

    let captures: Vec<CaptureRule> = step
        .capture
        .into_iter()
        .map(|(name, expr)| {
            vars.intern(&name);
            CaptureRule { name, expr }
        })
        .collect();

    let assertions: Vec<AssertionRule> = step
        .assert
        .into_iter()
        .map(|expr| AssertionRule { expr })
        .collect();

    let name = step
        .name
        .unwrap_or_else(|| format!("step_{}_{}", idx + 1, method_str));

    Ok(ScenarioStep {
        name,
        method: method_str,
        url: url_for_guardrail,
        url_template,
        headers,
        body: Bytes::from(body_str.into_bytes()),
        compiled,
        think_time,
        captures,
        assertions,
    })
}

/// Replaces `{{ ... }}` placeholders inside a URL with safe placeholder tokens so `Url::parse`
/// can extract the scheme/host/port for pre-socket guardrail validation.
pub(crate) fn sanitize_template_url(raw: &str) -> Result<Url, CelerError> {
    let mut cleaned = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        cleaned.push_str(&rest[..open]);
        if let Some(close) = rest[open + 2..].find("}}") {
            cleaned.push_str("placeholder");
            rest = &rest[open + 2 + close + 2..];
        } else {
            cleaned.push_str(&rest[open..]);
            rest = "";
            break;
        }
    }
    cleaned.push_str(rest);
    Url::parse(&cleaned)
        .map_err(|e| CelerError::ParseError(format!("invalid step URL '{raw}': {e}")))
}
