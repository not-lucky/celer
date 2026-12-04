use celer_core::{SampledRequestRecord, redact_header_value, redact_url};
use url::Url;

/// Shell-quotes a single argument safely for POSIX shells (`'...'`).
fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'?' | b'&' | b'%'
                )
        })
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Builds a minimal reproducible `curl` command with automatic secret redaction unless `redact == false`.
pub fn format_curl_command(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    redact: bool,
) -> String {
    let safe_url = match Url::parse(url) {
        Ok(parsed) => redact_url(&parsed, redact),
        Err(_) => url.to_string(),
    };

    let mut parts = Vec::with_capacity(4 + headers.len() * 2);
    parts.push("curl".to_string());
    if !method.eq_ignore_ascii_case("GET") {
        parts.push("-X".to_string());
        parts.push(shell_quote(&method.to_ascii_uppercase()));
    }
    for (k, v) in headers {
        let safe_val = redact_header_value(k, v, redact);
        parts.push("-H".to_string());
        parts.push(shell_quote(&format!("{k}: {safe_val}")));
    }
    if let Some(b) = body
        && !b.is_empty()
    {
        parts.push("--data".to_string());
        parts.push(shell_quote(b));
    }
    parts.push(shell_quote(&safe_url));
    parts.join(" ")
}

/// Builds a minimal reproducible `curl` command from a `SampledRequestRecord`.
pub fn format_curl_from_record(record: &SampledRequestRecord, redact: bool) -> String {
    format_curl_command(
        &record.method,
        &record.url,
        &record.headers,
        record.body_preview.as_deref(),
        redact,
    )
}
