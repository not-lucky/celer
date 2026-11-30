use crate::config::ThinkTime;
use crate::error::CelerError;
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use url::Url;

/// Immutable execution plan compiled from CLI flags or scenario specs before traffic starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioPlan {
    pub name: String,
    pub base_url: Option<Url>,
    pub feeders: Vec<DataFeeder>,
    pub scenarios: Vec<WeightedScenario>,
    pub replay_schedule: Option<ReplayPlan>,
}

impl ScenarioPlan {
    /// Creates a single-step static `ScenarioPlan` directly from a target URL, method, headers, and body.
    pub fn single_request(
        method: http::Method,
        url: Url,
        headers: Vec<(String, String)>,
        body: Bytes,
        keep_alive: bool,
    ) -> Result<Self, CelerError> {
        let wire = build_http1_wire_request(&method, &url, &headers, &body, keep_alive)?;
        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let step = ScenarioStep {
            name: format!("{} {}", method.as_str(), path_and_query),
            method: method.as_str().to_string(),
            url: url.clone(),
            headers,
            body,
            compiled: CompiledRequest::StaticWire(wire),
            think_time: None,
            captures: Vec::new(),
            assertions: Vec::new(),
        };
        Ok(Self {
            name: step.name.clone(),
            base_url: Some(url),
            feeders: Vec::new(),
            scenarios: vec![WeightedScenario {
                name: "default".to_string(),
                weight: 1.0,
                steps: vec![step],
            }],
            replay_schedule: None,
        })
    }

    /// Returns true if every step across every scenario compiles to a static wire request
    /// with zero dynamic template evaluation, captures, or body assertions.
    pub fn is_static_fast_path_eligible(&self) -> bool {
        !self.scenarios.is_empty()
            && self.replay_schedule.is_none()
            && self.scenarios.iter().all(|s| {
                !s.steps.is_empty()
                    && s.steps.iter().all(|step| {
                        matches!(step.compiled, CompiledRequest::StaticWire(_))
                            && step.captures.is_empty()
                            && step.assertions.is_empty()
                    })
            })
    }

    /// Returns all unique target URLs referenced in the plan for pre-socket guardrail validation.
    pub fn target_urls(&self) -> Vec<&Url> {
        let mut urls = Vec::new();
        for scenario in &self.scenarios {
            for step in &scenario.steps {
                urls.push(&step.url);
            }
        }
        urls
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeightedScenario {
    pub name: String,
    pub weight: f64,
    pub steps: Vec<ScenarioStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioStep {
    pub name: String,
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    #[serde(skip)]
    pub body: Bytes,
    #[serde(skip)]
    pub compiled: CompiledRequest,
    pub think_time: Option<ThinkTime>,
    pub captures: Vec<CaptureRule>,
    pub assertions: Vec<AssertionRule>,
}

#[derive(Debug, Clone, Default)]
pub enum CompiledRequest {
    /// Pre-serialized HTTP/1.1 wire frame ready for zero-allocation dispatch.
    StaticWire(Bytes),
    /// Pre-compiled bytecode template segments for dynamic rendering into a scratch buffer.
    BytecodeTemplate(Vec<TemplateSegment>),
    #[default]
    Empty,
}

#[derive(Debug, Clone)]
pub enum TemplateSegment {
    Literal(Bytes),
    Var(usize),
    Generator(GeneratorKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneratorKind {
    UuidV4,
    RandInt,
    TimestampMs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureRule {
    pub name: String,
    pub expr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssertionRule {
    pub expr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataFeeder {
    pub name: String,
    pub path: String,
    pub strategy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayPlan {
    pub speed: f64,
    pub entry_count: usize,
}

/// Input source passed to a `ScenarioLoader`.
#[derive(Debug, Clone)]
pub enum ScenarioSource {
    Url {
        method: http::Method,
        url: Url,
        headers: Vec<(String, String)>,
        body: Bytes,
        keep_alive: bool,
    },
    FilePath(std::path::PathBuf),
    CurlCommand(String),
}

/// Formats a complete HTTP/1.1 wire request once at startup for zero-allocation steady-state dispatch.
pub fn build_http1_wire_request(
    method: &http::Method,
    url: &Url,
    headers: &[(String, String)],
    body: &[u8],
    keep_alive: bool,
) -> Result<Bytes, CelerError> {
    let host = url.host_str().ok_or_else(|| {
        CelerError::InvalidConfig(format!("target URL '{url}' is missing a hostname"))
    })?;

    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => {
            if url.path().is_empty() {
                "/".to_string()
            } else {
                url.path().to_string()
            }
        }
    };

    let host_header = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };

    let mut has_host = false;
    let mut has_connection = false;
    let mut has_content_length = false;
    let mut has_user_agent = false;

    for (k, _) in headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        } else if k.eq_ignore_ascii_case("connection") {
            has_connection = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        } else if k.eq_ignore_ascii_case("user-agent") {
            has_user_agent = true;
        }
    }

    let mut buf = BytesMut::with_capacity(256 + body.len());
    buf.put_slice(method.as_str().as_bytes());
    buf.put_slice(b" ");
    buf.put_slice(path_and_query.as_bytes());
    buf.put_slice(b" HTTP/1.1\r\n");

    if !has_host {
        buf.put_slice(b"Host: ");
        buf.put_slice(host_header.as_bytes());
        buf.put_slice(b"\r\n");
    }

    if !has_user_agent {
        buf.put_slice(b"User-Agent: celer/");
        buf.put_slice(env!("CARGO_PKG_VERSION").as_bytes());
        buf.put_slice(b"\r\n");
    }

    if !has_connection {
        if keep_alive {
            buf.put_slice(b"Connection: keep-alive\r\n");
        } else {
            buf.put_slice(b"Connection: close\r\n");
        }
    }

    if !body.is_empty() && !has_content_length {
        buf.put_slice(b"Content-Length: ");
        buf.put_slice(body.len().to_string().as_bytes());
        buf.put_slice(b"\r\n");
    }

    for (k, v) in headers {
        buf.put_slice(k.as_bytes());
        buf.put_slice(b": ");
        buf.put_slice(v.as_bytes());
        buf.put_slice(b"\r\n");
    }

    buf.put_slice(b"\r\n");
    buf.put_slice(body);

    Ok(buf.freeze())
}
