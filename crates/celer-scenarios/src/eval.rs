use crate::template::VarTable;
use celer_core::{AssertionRule, CaptureRule, CelerError};
use regex::Regex;

/// Response view passed to pre-compiled capture and assertion evaluators.
pub struct ResponseView<'a> {
    pub status: u16,
    pub duration_ms: f64,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

/// Pre-compiled capture extractor bound to a dense `VarSlotId`.
#[derive(Debug, Clone)]
pub struct CompiledCapture {
    pub name: String,
    pub slot_id: usize,
    pub kind: CaptureKind,
}

#[derive(Debug, Clone)]
pub enum CaptureKind {
    JsonPath(Vec<JsonPathToken>),
    Regex(Regex),
    Header(String),
    XPath(CompiledXPath),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonPathToken {
    Key(String),
    Index(usize),
}

/// Pre-compiled assertion predicate.
#[derive(Debug, Clone)]
pub struct CompiledAssertion {
    pub raw: String,
    pub kind: AssertionKind,
}

#[derive(Debug, Clone)]
pub enum AssertionKind {
    StatusEq(u16),
    StatusNe(u16),
    StatusInRange(u16, u16),
    DurationLt(f64),
    DurationLte(f64),
    HeaderEq(String, String),
    JsonPathEq(Vec<JsonPathToken>, String),
    JsonPathExists(Vec<JsonPathToken>),
    BodyContains(String),
    BodyRegex(Regex),
}

impl CompiledCapture {
    /// Compiles a `CaptureRule` (`jsonpath:$.a.b`, `regex:<pat>`, `header:<Name>`, `xpath:<expr>`).
    pub fn compile(rule: &CaptureRule, vars: &mut VarTable) -> Result<Self, CelerError> {
        let expr = rule.expr.trim();
        let kind = if let Some(jp) = expr.strip_prefix("jsonpath:") {
            CaptureKind::JsonPath(parse_jsonpath(jp.trim())?)
        } else if let Some(pat) = expr.strip_prefix("regex:") {
            let re = Regex::new(pat.trim()).map_err(|e| {
                CelerError::ParseError(format!("invalid capture regex '{}': {e}", rule.expr))
            })?;
            CaptureKind::Regex(re)
        } else if let Some(hdr) = expr.strip_prefix("header:") {
            CaptureKind::Header(hdr.trim().to_string())
        } else if let Some(xp) = expr.strip_prefix("xpath:") {
            CaptureKind::XPath(compile_simple_xpath(xp.trim())?)
        } else if expr.starts_with("$.") || expr == "$" {
            CaptureKind::JsonPath(parse_jsonpath(expr)?)
        } else {
            return Err(CelerError::ParseError(format!(
                "unsupported capture expression '{}'; expected jsonpath:..., regex:..., header:..., or xpath:...",
                rule.expr
            )));
        };

        let slot_id = vars.intern(&rule.name);
        Ok(Self {
            name: rule.name.clone(),
            slot_id,
            kind,
        })
    }

    /// Extracts the captured string value from `resp` (returns `None` if absent).
    pub fn extract(
        &self,
        resp: &ResponseView<'_>,
        parsed_json: Option<&serde_json::Value>,
    ) -> Option<String> {
        match &self.kind {
            CaptureKind::JsonPath(tokens) => {
                let root = parsed_json?;
                let val = eval_jsonpath(root, tokens)?;
                Some(json_value_to_string(val))
            }
            CaptureKind::Regex(re) => {
                let body_str = std::str::from_utf8(resp.body).ok()?;
                let caps = re.captures(body_str)?;
                caps.get(1)
                    .or_else(|| caps.get(0))
                    .map(|m| m.as_str().to_string())
            }
            CaptureKind::Header(name) => resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone()),
            CaptureKind::XPath(compiled) => {
                let body_str = std::str::from_utf8(resp.body).ok()?;
                eval_compiled_xpath(body_str, compiled)
            }
        }
    }
}

impl CompiledAssertion {
    /// Compiles an `AssertionRule` from YAML or `.hurl` syntax.
    pub fn compile(rule: &AssertionRule) -> Result<Self, CelerError> {
        let raw = rule.expr.trim();

        // status == 200 / status != 500 / status in 200..299
        if let Some(rest) = raw.strip_prefix("status ") {
            let rest = rest.trim();
            if let Some(v) = rest.strip_prefix("==") {
                let code: u16 = v.trim().parse().map_err(|_| {
                    CelerError::ParseError(format!("invalid status code in '{raw}'"))
                })?;
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::StatusEq(code),
                });
            }
            if let Some(v) = rest.strip_prefix("!=") {
                let code: u16 = v.trim().parse().map_err(|_| {
                    CelerError::ParseError(format!("invalid status code in '{raw}'"))
                })?;
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::StatusNe(code),
                });
            }
            if let Some(range) = rest.strip_prefix("in ") {
                let (lo_s, hi_s) = range.trim().split_once("..").ok_or_else(|| {
                    CelerError::ParseError(format!("invalid status range in '{raw}'"))
                })?;
                let hi_clean = hi_s.trim_start_matches('=');
                let lo: u16 = lo_s.trim().parse().map_err(|_| {
                    CelerError::ParseError(format!("invalid range start in '{raw}'"))
                })?;
                let hi: u16 = hi_clean
                    .trim()
                    .parse()
                    .map_err(|_| CelerError::ParseError(format!("invalid range end in '{raw}'")))?;
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::StatusInRange(lo, hi),
                });
            }
        }

        // duration < 150ms / duration <= 150
        if let Some(rest) = raw.strip_prefix("duration ") {
            let rest = rest.trim();
            if let Some(v) = rest.strip_prefix("<=") {
                let ms = parse_duration_ms(v.trim())?;
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::DurationLte(ms),
                });
            }
            if let Some(v) = rest.strip_prefix('<') {
                let ms = parse_duration_ms(v.trim())?;
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::DurationLt(ms),
                });
            }
        }

        // header["X-Cache"] == "HIT" or header "X-Cache" == "HIT"
        if let Some(rest) = raw.strip_prefix("header") {
            let rest = rest.trim();
            if let Some((lhs, rhs)) = rest.split_once("==") {
                let hdr_name = lhs
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string();
                let expected = unquote_scalar(rhs.trim());
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::HeaderEq(hdr_name, expected),
                });
            }
        }

        // jsonpath("$.ok") == true  OR  jsonpath "$.status" == "ok"  OR  jsonpath "$.id" exists
        if let Some(rest) = raw.strip_prefix("jsonpath") {
            let rest = rest.trim();
            if let Some((lhs, rhs)) = rest.split_once("==") {
                let jp_str = lhs
                    .trim()
                    .trim_start_matches('(')
                    .trim_end_matches(')')
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                let tokens = parse_jsonpath(jp_str)?;
                let expected = unquote_scalar(rhs.trim());
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::JsonPathEq(tokens, expected),
                });
            }
            if let Some(lhs) = rest.strip_suffix("exists") {
                let jp_str = lhs
                    .trim()
                    .trim_start_matches('(')
                    .trim_end_matches(')')
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                let tokens = parse_jsonpath(jp_str)?;
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::JsonPathExists(tokens),
                });
            }
        }

        // body contains "success"  OR  body matches "regex"
        if let Some(rest) = raw.strip_prefix("body ") {
            let rest = rest.trim();
            if let Some(needle) = rest.strip_prefix("contains ") {
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::BodyContains(unquote_scalar(needle.trim())),
                });
            }
            if let Some(pat) = rest.strip_prefix("matches ") {
                let re = Regex::new(&unquote_scalar(pat.trim())).map_err(|e| {
                    CelerError::ParseError(format!("invalid assertion regex in '{raw}': {e}"))
                })?;
                return Ok(Self {
                    raw: raw.to_string(),
                    kind: AssertionKind::BodyRegex(re),
                });
            }
        }

        Err(CelerError::ParseError(format!(
            "unsupported assertion expression '{raw}'"
        )))
    }

    pub fn evaluate(
        &self,
        resp: &ResponseView<'_>,
        parsed_json: Option<&serde_json::Value>,
    ) -> bool {
        match &self.kind {
            AssertionKind::StatusEq(c) => resp.status == *c,
            AssertionKind::StatusNe(c) => resp.status != *c,
            AssertionKind::StatusInRange(lo, hi) => resp.status >= *lo && resp.status <= *hi,
            AssertionKind::DurationLt(limit) => resp.duration_ms < *limit,
            AssertionKind::DurationLte(limit) => resp.duration_ms <= *limit,
            AssertionKind::HeaderEq(name, expected) => resp
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(name) && v == expected),
            AssertionKind::JsonPathEq(tokens, expected) => parsed_json
                .and_then(|root| eval_jsonpath(root, tokens))
                .is_some_and(|v| match v {
                    serde_json::Value::String(s) => s == expected,
                    serde_json::Value::Bool(b) => expected == if *b { "true" } else { "false" },
                    serde_json::Value::Null => expected == "null",
                    other => other.to_string().as_str() == expected.as_str(),
                }),
            AssertionKind::JsonPathExists(tokens) => parsed_json
                .and_then(|root| eval_jsonpath(root, tokens))
                .is_some(),
            AssertionKind::BodyContains(needle) => {
                let nb = needle.as_bytes();
                nb.is_empty() || resp.body.windows(nb.len()).any(|w| w == nb)
            }
            AssertionKind::BodyRegex(re) => {
                std::str::from_utf8(resp.body).is_ok_and(|s| re.is_match(s))
            }
        }
    }
}

/// Parses a JSONPath expression like `$.access_token`, `$.items[0].id`, or `$.headers["authorization"]`.
pub fn parse_jsonpath(expr: &str) -> Result<Vec<JsonPathToken>, CelerError> {
    let trimmed = expr.trim();
    let rest = trimmed
        .strip_prefix('$')
        .ok_or_else(|| CelerError::ParseError(format!("JSONPath '{expr}' must start with '$'")))?;
    if rest.is_empty() {
        return Ok(Vec::new());
    }

    let mut tokens = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                if i > start {
                    tokens.push(JsonPathToken::Key(rest[start..i].to_string()));
                }
            }
            b'[' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(CelerError::ParseError(format!(
                        "unclosed '[' in JSONPath '{expr}'"
                    )));
                }
                let inner = rest[start..i].trim();
                i += 1; // skip ']'
                if inner.len() >= 2
                    && ((inner.starts_with('"') && inner.ends_with('"'))
                        || (inner.starts_with('\'') && inner.ends_with('\'')))
                {
                    tokens.push(JsonPathToken::Key(inner[1..inner.len() - 1].to_string()));
                } else {
                    let idx: usize = inner.parse().map_err(|_| {
                        CelerError::ParseError(format!(
                            "invalid array index '{inner}' in JSONPath '{expr}'"
                        ))
                    })?;
                    tokens.push(JsonPathToken::Index(idx));
                }
            }
            _ => {
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                tokens.push(JsonPathToken::Key(rest[start..i].to_string()));
            }
        }
    }
    Ok(tokens)
}

pub fn eval_jsonpath<'a>(
    root: &'a serde_json::Value,
    tokens: &[JsonPathToken],
) -> Option<&'a serde_json::Value> {
    let mut cur = root;
    for tok in tokens {
        cur = match tok {
            JsonPathToken::Key(k) => cur.get(k.as_str())?,
            JsonPathToken::Index(idx) => cur.get(*idx)?,
        };
    }
    Some(cur)
}

fn json_value_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

/// Pre-compiled XPath extractor supporting `//tag` text content and `//tag/@attr`.
#[derive(Debug, Clone)]
pub struct CompiledXPath {
    re: Option<Regex>,
    trim: bool,
}

fn compile_simple_xpath(expr: &str) -> Result<CompiledXPath, CelerError> {
    let cleaned = expr.trim().trim_start_matches('/');
    let parts: Vec<&str> = cleaned.split('/').filter(|s| !s.is_empty()).collect();
    let Some(&last) = parts.last() else {
        return Err(CelerError::ParseError(format!(
            "invalid empty xpath '{expr}'"
        )));
    };
    if let Some(attr) = last.strip_prefix('@') {
        let Some(tag) = parts.len().checked_sub(2).and_then(|i| parts.get(i)) else {
            return Err(CelerError::ParseError(format!(
                "invalid xpath '{expr}': attribute selector requires a parent tag"
            )));
        };
        let re = Regex::new(&format!(
            r#"<{tag}\b[^>]*\b{attr}\s*=\s*["']([^"']*)["']"#,
            tag = regex::escape(tag),
            attr = regex::escape(attr)
        ))
        .map_err(|e| CelerError::ParseError(format!("invalid xpath '{expr}': {e}")))?;
        Ok(CompiledXPath {
            re: Some(re),
            trim: false,
        })
    } else {
        let re = Regex::new(&format!(
            r#"<{tag}\b[^>]*>([^<]*)</{tag}>"#,
            tag = regex::escape(last)
        ))
        .map_err(|e| CelerError::ParseError(format!("invalid xpath '{expr}': {e}")))?;
        Ok(CompiledXPath {
            re: Some(re),
            trim: true,
        })
    }
}

fn eval_compiled_xpath(xml: &str, compiled: &CompiledXPath) -> Option<String> {
    let re = compiled.re.as_ref()?;
    let m = re.captures(xml).and_then(|c| c.get(1))?;
    if compiled.trim {
        Some(m.as_str().trim().to_string())
    } else {
        Some(m.as_str().to_string())
    }
}

fn parse_duration_ms(raw: &str) -> Result<f64, CelerError> {
    if let Ok(ms) = raw.parse::<f64>() {
        return Ok(ms);
    }
    let d = humantime::parse_duration(raw)
        .map_err(|e| CelerError::ParseError(format!("invalid duration '{raw}': {e}")))?;
    Ok(d.as_secs_f64() * 1_000.0)
}

fn unquote_scalar(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}
