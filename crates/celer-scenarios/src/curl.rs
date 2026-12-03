use base64::Engine;
use bytes::Bytes;
use celer_core::{CelerError, ScenarioPlan};
use url::Url;

/// Result of parsing a `curl` command with POSIX shell lexing.
#[derive(Debug, Clone)]
pub struct ParsedCurl {
    pub plan: ScenarioPlan,
    pub insecure: bool,
    pub http2: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct ShellToken {
    value: String,
    column: usize,
}

/// Parses a `curl ...` command string (e.g. copied from browser DevTools) into a `ScenarioPlan`.
pub fn parse_curl_command(input: &str, keep_alive: bool) -> Result<ParsedCurl, CelerError> {
    let tokens = lex_posix_shell(input)?;
    if tokens.is_empty() {
        return Err(CelerError::ParseError("empty curl command".into()));
    }

    let mut idx = 0usize;
    if tokens[0].value == "curl" {
        idx = 1;
    }

    let mut method: Option<String> = None;
    let mut url_str: Option<String> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut data_parts: Vec<String> = Vec::new();
    let mut insecure = false;
    let mut http2 = false;
    let mut warnings = Vec::new();

    while idx < tokens.len() {
        let tok = &tokens[idx];
        let val = tok.value.as_str();
        match val {
            "-X" | "--request" => {
                idx += 1;
                let m = tokens.get(idx).ok_or_else(|| {
                    CelerError::ParseError(format!(
                        "missing method after '{val}' at column {}",
                        tok.column
                    ))
                })?;
                method = Some(m.value.to_ascii_uppercase());
            }
            "-H" | "--header" => {
                idx += 1;
                let h = tokens.get(idx).ok_or_else(|| {
                    CelerError::ParseError(format!(
                        "missing header value after '{val}' at column {}",
                        tok.column
                    ))
                })?;
                if let Some((k, v)) = h.value.split_once(':') {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                } else {
                    warnings.push(format!(
                        "column {}: ignored header without ':' ('{}')",
                        h.column, h.value
                    ));
                }
            }
            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-urlencode"
            | "--data-ascii" => {
                idx += 1;
                let d = tokens.get(idx).ok_or_else(|| {
                    CelerError::ParseError(format!(
                        "missing body after '{val}' at column {}",
                        tok.column
                    ))
                })?;
                if let Some(path) = d.value.strip_prefix('@') {
                    let content = std::fs::read_to_string(path).map_err(|e| {
                        CelerError::InvalidConfig(format!(
                            "failed to read curl data file '@{path}': {e}"
                        ))
                    })?;
                    data_parts.push(content);
                } else {
                    data_parts.push(d.value.clone());
                }
                if method.is_none() {
                    method = Some("POST".to_string());
                }
            }
            "-F" | "--form" => {
                idx += 1;
                let f = tokens.get(idx).ok_or_else(|| {
                    CelerError::ParseError(format!(
                        "missing form field after '{val}' at column {}",
                        tok.column
                    ))
                })?;
                data_parts.push(f.value.clone());
                if method.is_none() {
                    method = Some("POST".to_string());
                }
            }
            "-u" | "--user" => {
                idx += 1;
                let creds = tokens.get(idx).ok_or_else(|| {
                    CelerError::ParseError(format!(
                        "missing credentials after '{val}' at column {}",
                        tok.column
                    ))
                })?;
                let encoded = base64::engine::general_purpose::STANDARD.encode(&creds.value);
                headers.push(("Authorization".to_string(), format!("Basic {encoded}")));
            }
            "-A" | "--user-agent" => {
                idx += 1;
                let ua = tokens.get(idx).ok_or_else(|| {
                    CelerError::ParseError(format!(
                        "missing user-agent after '{val}' at column {}",
                        tok.column
                    ))
                })?;
                headers.push(("User-Agent".to_string(), ua.value.clone()));
            }
            "-b" | "--cookie" => {
                idx += 1;
                let ck = tokens.get(idx).ok_or_else(|| {
                    CelerError::ParseError(format!(
                        "missing cookie after '{val}' at column {}",
                        tok.column
                    ))
                })?;
                headers.push(("Cookie".to_string(), ck.value.clone()));
            }
            "-k" | "--insecure" => {
                insecure = true;
            }
            "--http2" => {
                http2 = true;
            }
            "--compressed" => {
                if !headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
                {
                    headers.push((
                        "Accept-Encoding".to_string(),
                        "gzip, deflate, br".to_string(),
                    ));
                }
            }
            "-s" | "--silent" | "-S" | "--show-error" | "-i" | "--include" | "-v" | "--verbose"
            | "-L" | "--location" => {
                warnings.push(format!(
                    "column {}: curl flag '{val}' safely ignored during benchmark import",
                    tok.column
                ));
            }
            "--url" => {
                idx += 1;
                let u = tokens.get(idx).ok_or_else(|| {
                    CelerError::ParseError(format!(
                        "missing URL after '--url' at column {}",
                        tok.column
                    ))
                })?;
                url_str = Some(u.value.clone());
            }
            other if other.starts_with('-') => {
                warnings.push(format!(
                    "column {}: unsupported curl flag '{other}' ignored (use equivalent celer CLI flag if needed)",
                    tok.column
                ));
            }
            positional => {
                if url_str.is_none() {
                    url_str = Some(positional.to_string());
                }
            }
        }
        idx += 1;
    }

    let raw_url = url_str.ok_or_else(|| {
        CelerError::ParseError("curl command does not contain a target URL".into())
    })?;
    let url = Url::parse(&raw_url).map_err(|e| {
        CelerError::ParseError(format!("invalid URL '{raw_url}' in curl command: {e}"))
    })?;
    let http_method = http::Method::from_bytes(method.as_deref().unwrap_or("GET").as_bytes())
        .map_err(|e| CelerError::ParseError(format!("invalid HTTP method in curl command: {e}")))?;
    let body = if data_parts.is_empty() {
        Bytes::new()
    } else {
        Bytes::from(data_parts.join("&").into_bytes())
    };

    let plan = ScenarioPlan::single_request(http_method, url, headers, body, keep_alive)?;
    Ok(ParsedCurl {
        plan,
        insecure,
        http2,
        warnings,
    })
}

/// Full POSIX shell lexer supporting `'...'`, `"..."`, ANSI-C `$'...'`, backslash escapes,
/// and `\` newline continuations.
fn lex_posix_shell(input: &str) -> Result<Vec<ShellToken>, CelerError> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        // Skip whitespace and `\` line continuations
        while i < chars.len() {
            if chars[i].is_whitespace() {
                i += 1;
            } else if chars[i] == '\\' && chars.get(i + 1) == Some(&'\n') {
                i += 2;
            } else if chars[i] == '\\'
                && chars.get(i + 1) == Some(&'\r')
                && chars.get(i + 2) == Some(&'\n')
            {
                i += 3;
            } else {
                break;
            }
        }
        if i >= chars.len() {
            break;
        }

        let start_col = i + 1;
        let mut cur = String::new();

        while i < chars.len() && !chars[i].is_whitespace() {
            match chars[i] {
                '\\' => {
                    i += 1;
                    if i >= chars.len() {
                        break;
                    }
                    if chars[i] == '\n' {
                        i += 1;
                        continue;
                    }
                    cur.push(chars[i]);
                    i += 1;
                }
                '\'' => {
                    i += 1;
                    let mut closed = false;
                    while i < chars.len() {
                        if chars[i] == '\'' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        cur.push(chars[i]);
                        i += 1;
                    }
                    if !closed {
                        return Err(CelerError::ParseError(format!(
                            "unterminated single quote starting at column {start_col}"
                        )));
                    }
                }
                '"' => {
                    i += 1;
                    let mut closed = false;
                    while i < chars.len() {
                        if chars[i] == '"' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        if chars[i] == '\\' && i + 1 < chars.len() {
                            let next = chars[i + 1];
                            if matches!(next, '"' | '\\' | '$' | '`') {
                                cur.push(next);
                                i += 2;
                                continue;
                            }
                            if next == '\n' {
                                i += 2;
                                continue;
                            }
                        }
                        cur.push(chars[i]);
                        i += 1;
                    }
                    if !closed {
                        return Err(CelerError::ParseError(format!(
                            "unterminated double quote starting at column {start_col}"
                        )));
                    }
                }
                '$' if chars.get(i + 1) == Some(&'\'') => {
                    // ANSI-C quoting: $'...'
                    i += 2;
                    let mut closed = false;
                    while i < chars.len() {
                        if chars[i] == '\'' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        if chars[i] == '\\' && i + 1 < chars.len() {
                            i += 1;
                            match chars[i] {
                                'n' => cur.push('\n'),
                                'r' => cur.push('\r'),
                                't' => cur.push('\t'),
                                '\\' => cur.push('\\'),
                                '\'' => cur.push('\''),
                                '"' => cur.push('"'),
                                other => cur.push(other),
                            }
                            i += 1;
                        } else {
                            cur.push(chars[i]);
                            i += 1;
                        }
                    }
                    if !closed {
                        return Err(CelerError::ParseError(format!(
                            "unterminated $'...' ANSI-C quote starting at column {start_col}"
                        )));
                    }
                }
                ch => {
                    cur.push(ch);
                    i += 1;
                }
            }
        }

        tokens.push(ShellToken {
            value: cur,
            column: start_col,
        });
    }

    Ok(tokens)
}
