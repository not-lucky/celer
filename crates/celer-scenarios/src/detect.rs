use celer_core::CelerError;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Auto-detected input mode (see ADR 0007).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedInput {
    Url(String),
    Curl(String),
    OpenApi(PathBuf),
    YamlWorkflow(PathBuf),
    Hurl(PathBuf),
    AccessLog(PathBuf),
    Lua(PathBuf),
}

/// Automatically detects the input mode from a positional argument (`celer <INPUT>`).
pub fn detect_input(raw: &str) -> Result<DetectedInput, CelerError> {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Ok(DetectedInput::Url(trimmed.to_string()));
    }
    if trimmed.starts_with("curl ") || trimmed == "curl" {
        return Ok(DetectedInput::Curl(trimmed.to_string()));
    }

    let path = PathBuf::from(trimmed);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    match ext.as_str() {
        "hurl" => Ok(DetectedInput::Hurl(path)),
        "log" => Ok(DetectedInput::AccessLog(path)),
        "lua" => Ok(DetectedInput::Lua(path)),
        "yaml" | "yml" => {
            if is_openapi_file(&path) {
                Ok(DetectedInput::OpenApi(path))
            } else {
                Ok(DetectedInput::YamlWorkflow(path))
            }
        }
        "json" => {
            if is_openapi_file(&path) {
                Ok(DetectedInput::OpenApi(path))
            } else {
                Ok(DetectedInput::AccessLog(path))
            }
        }
        _ => {
            if path.exists() {
                let lines = read_head_lines(&path, 30);
                if let Some(first) = lines.iter().find(|l| !l.trim().is_empty())
                    && (first.contains("HTTP/1.") || first.contains("HTTP/2"))
                {
                    return Ok(DetectedInput::AccessLog(path));
                }
                if lines
                    .iter()
                    .any(|l| l.contains("openapi:") || l.contains("\"openapi\""))
                {
                    return Ok(DetectedInput::OpenApi(path));
                }
                Ok(DetectedInput::YamlWorkflow(path))
            } else {
                Err(CelerError::ParseError(format!(
                    "could not detect input type for '{trimmed}'; expected a URL (http://...), 'curl ...', .yaml/.yml, .hurl, or .log file"
                )))
            }
        }
    }
}

fn read_head_lines(path: &Path, limit: usize) -> Vec<String> {
    use std::io::{BufRead, BufReader};
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut reader = BufReader::new(file);
    let mut out = Vec::with_capacity(limit);
    let mut line = String::new();
    for _ in 0..limit {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => out.push(line.clone()),
        }
    }
    out
}

fn is_openapi_file(path: &Path) -> bool {
    read_head_lines(path, 30)
        .iter()
        .any(|l| l.trim_start().starts_with("openapi:") || l.contains("\"openapi\""))
}

/// Reads clipboard content for `celer --paste` (supports `CELER_CLIPBOARD` override for headless
/// CI/tests, plus `pbpaste`, `wl-paste`, `xclip`, and `xsel`).
pub fn read_clipboard_paste() -> Result<String, CelerError> {
    if let Ok(val) = std::env::var("CELER_CLIPBOARD")
        && !val.trim().is_empty()
    {
        return Ok(val);
    }

    let candidates: &[(&str, &[&str])] = &[
        ("pbpaste", &[]),
        ("wl-paste", &["--no-newline"]),
        ("xclip", &["-o", "-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--output"]),
    ];

    for (bin, args) in candidates {
        if let Ok(out) = Command::new(bin).args(*args).output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                return Ok(text);
            }
        }
    }

    Err(CelerError::InvalidConfig(
        "clipboard is empty or no clipboard utility (pbpaste/wl-paste/xclip/xsel) is available; pass --curl or a URL directly".into(),
    ))
}
