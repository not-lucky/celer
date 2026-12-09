use bytes::Bytes;
use celer_core::{
    CelerError, CompiledRequest, ScenarioPlan, ScenarioStep, WeightedScenario,
    build_http1_wire_request,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use url::Url;

/// Optional override file (`--override-file overrides.yaml`) for OpenAPI auth headers & payloads.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpenApiOverrides {
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub operations: BTreeMap<String, serde_json::Value>,
}

/// Parses an OpenAPI 3.x YAML or JSON document into a weighted `ScenarioPlan` with
/// schema-valid synthesized parameters and JSON request bodies.
pub fn parse_openapi_spec(
    contents: &str,
    base_url_override: Option<&Url>,
    allowed_methods: Option<&[String]>,
    overrides: Option<&OpenApiOverrides>,
    keep_alive: bool,
) -> Result<ScenarioPlan, CelerError> {
    let doc: serde_json::Value = serde_yaml::from_str(contents)
        .map_err(|e| CelerError::ParseError(format!("invalid OpenAPI 3.x document: {e}")))?;

    if doc.get("openapi").is_none() {
        return Err(CelerError::ParseError(
            "document does not contain an 'openapi' 3.x version field".into(),
        ));
    }

    let base_url = if let Some(u) = base_url_override {
        u.clone()
    } else if let Some(srv_url) = doc
        .get("servers")
        .and_then(|s| s.as_array())
        .and_then(|arr| arr.first())
        .and_then(|s| s.get("url"))
        .and_then(|u| u.as_str())
    {
        Url::parse(srv_url).map_err(|e| {
            CelerError::ParseError(format!("invalid OpenAPI server URL '{srv_url}': {e}"))
        })?
    } else {
        return Err(CelerError::InvalidConfig(
            "OpenAPI spec has no 'servers' entry; pass --base-url <URL>".into(),
        ));
    };

    let paths = doc
        .get("paths")
        .and_then(|p| p.as_object())
        .ok_or_else(|| CelerError::ParseError("OpenAPI spec missing 'paths' object".into()))?;

    let method_filter: Option<Vec<String>> = allowed_methods.map(|ms| {
        ms.iter()
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect()
    });

    let mut scenarios = Vec::new();
    const HTTP_METHODS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];

    for (raw_path, path_item) in paths {
        let Some(item_obj) = path_item.as_object() else {
            continue;
        };
        for &m_lower in HTTP_METHODS {
            let Some(op) = item_obj.get(m_lower) else {
                continue;
            };
            let m_upper = m_lower.to_ascii_uppercase();
            if let Some(ref filter) = method_filter
                && !filter.contains(&m_upper)
            {
                continue;
            }

            let op_id = op
                .get("operationId")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("{m_upper} {raw_path}"));

            // Resolve path & query parameters from examples / defaults / schema types
            let mut resolved_path = raw_path.clone();
            let mut query_pairs: Vec<(String, String)> = Vec::new();
            let mut headers: Vec<(String, String)> = overrides
                .map(|o| {
                    o.headers
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();

            if let Some(params) = op.get("parameters").and_then(|p| p.as_array()) {
                for p in params {
                    let Some(name) = p.get("name").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let location = p.get("in").and_then(|v| v.as_str()).unwrap_or("query");
                    let val = p
                        .get("example")
                        .cloned()
                        .or_else(|| p.get("schema").map(|s| synthesize_from_schema(s, &doc, 0)))
                        .unwrap_or_else(|| serde_json::Value::String("sample".into()));
                    let val_str = scalar_to_string(&val);
                    match location {
                        "path" => {
                            resolved_path = resolved_path.replace(&format!("{{{name}}}"), &val_str);
                        }
                        "query" => {
                            query_pairs.push((name.to_string(), val_str));
                        }
                        "header" => {
                            headers.push((name.to_string(), val_str));
                        }
                        _ => {}
                    }
                }
            }

            // Fill any remaining `{param}` path placeholders deterministically
            while let Some(open) = resolved_path.find('{') {
                if let Some(close) = resolved_path[open..].find('}') {
                    resolved_path.replace_range(open..=open + close, "1");
                } else {
                    break;
                }
            }

            // Preserve any path prefix on `base_url` (e.g., `https://api.example.com/v1` + `/users`).
            let base_prefix = base_url.as_str().trim_end_matches('/');
            let combined = if resolved_path.starts_with('/') {
                format!("{base_prefix}{resolved_path}")
            } else {
                format!("{base_prefix}/{resolved_path}")
            };
            let mut full_url = Url::parse(&combined).map_err(|e| {
                CelerError::ParseError(format!(
                    "failed to join OpenAPI path '{resolved_path}' with base_url '{base_url}': {e}"
                ))
            })?;
            if !query_pairs.is_empty() {
                let mut qp = full_url.query_pairs_mut();
                for (k, v) in query_pairs {
                    qp.append_pair(&k, &v);
                }
            }

            // Synthesize JSON body if `requestBody` exists or override is provided
            let body_val = overrides
                .and_then(|o| o.operations.get(&op_id).cloned())
                .or_else(|| {
                    op.get("requestBody")
                        .and_then(|rb| rb.get("content"))
                        .and_then(|c| c.get("application/json"))
                        .and_then(|media| {
                            media.get("example").cloned().or_else(|| {
                                media
                                    .get("schema")
                                    .map(|s| synthesize_from_schema(s, &doc, 0))
                            })
                        })
                });

            let body = if let Some(val) = body_val {
                if !headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                {
                    headers.push(("Content-Type".to_string(), "application/json".to_string()));
                }
                let json_bytes = serde_json::to_vec(&val).unwrap_or_default();
                Bytes::from(json_bytes)
            } else {
                Bytes::new()
            };

            let method = http::Method::from_bytes(m_upper.as_bytes()).map_err(|e| {
                CelerError::ParseError(format!("invalid OpenAPI method '{m_upper}': {e}"))
            })?;
            let wire = build_http1_wire_request(&method, &full_url, &headers, &body, keep_alive)?;

            scenarios.push(WeightedScenario {
                name: op_id.clone(),
                weight: 1.0,
                steps: vec![ScenarioStep {
                    name: op_id,
                    method: m_upper,
                    url: full_url,
                    url_template: None,
                    headers,
                    body,
                    compiled: CompiledRequest::StaticWire(wire),
                    think_time: None,
                    captures: Vec::new(),
                    assertions: Vec::new(),
                }],
            });
        }
    }

    if scenarios.is_empty() {
        return Err(CelerError::ParseError(
            "OpenAPI spec yielded zero matching operations".into(),
        ));
    }

    let title = doc
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(|t| t.as_str())
        .unwrap_or("openapi");
    Ok(ScenarioPlan {
        name: format!("openapi:{title} ({} ops)", scenarios.len()),
        base_url: Some(base_url),
        feeders: Vec::new(),
        scenarios,
        replay_schedule: None,
        lua_script: None,
    })
}

fn synthesize_from_schema(
    schema: &serde_json::Value,
    root: &serde_json::Value,
    depth: usize,
) -> serde_json::Value {
    if depth > 6 {
        return serde_json::Value::Null;
    }
    if let Some(ref_str) = schema.get("$ref").and_then(|r| r.as_str())
        && let Some(target) = resolve_json_pointer(root, ref_str)
    {
        return synthesize_from_schema(target, root, depth + 1);
    }
    if let Some(ex) = schema.get("example") {
        return ex.clone();
    }
    if let Some(def) = schema.get("default") {
        return def.clone();
    }
    if let Some(first_enum) = schema
        .get("enum")
        .and_then(|e| e.as_array())
        .and_then(|arr| arr.first())
    {
        return first_enum.clone();
    }

    match schema
        .get("type")
        .and_then(|t| t.as_str())
        .unwrap_or("object")
    {
        "string" => match schema.get("format").and_then(|f| f.as_str()) {
            Some("uuid") => {
                serde_json::Value::String("00000000-0000-4000-8000-000000000001".into())
            }
            Some("email") => serde_json::Value::String("bench@example.com".into()),
            Some("date-time") => serde_json::Value::String("2026-01-01T00:00:00Z".into()),
            Some("date") => serde_json::Value::String("2026-01-01".into()),
            _ => serde_json::Value::String("sample".into()),
        },
        "integer" => serde_json::json!(1),
        "number" => serde_json::json!(1.0),
        "boolean" => serde_json::json!(true),
        "array" => {
            let item = schema
                .get("items")
                .map(|i| synthesize_from_schema(i, root, depth + 1))
                .unwrap_or_else(|| serde_json::json!("item"));
            serde_json::Value::Array(vec![item])
        }
        "object" => {
            let mut map = serde_json::Map::new();
            if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
                for (k, v) in props {
                    map.insert(k.clone(), synthesize_from_schema(v, root, depth + 1));
                }
            }
            serde_json::Value::Object(map)
        }
        _ => serde_json::Value::String("sample".into()),
    }
}

fn resolve_json_pointer<'a>(
    root: &'a serde_json::Value,
    pointer: &str,
) -> Option<&'a serde_json::Value> {
    let path = pointer.strip_prefix("#/")?;
    let mut cur = root;
    for seg in path.split('/') {
        let key = seg.replace("~1", "/").replace("~0", "~");
        cur = cur.get(&key)?;
    }
    Some(cur)
}

fn scalar_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
