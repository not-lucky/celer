use celer_mcp::{McpPolicy, McpServer};
use celer_server::start_test_server;
use serde_json::json;
use std::time::Duration;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_enforces_default_deny_and_startup_ceilings() {
    let dir = TempDir::new().unwrap();
    let policy = McpPolicy::new(
        Vec::new(), // default-deny: localhost, 127.0.0.1, ::1 only
        Some(500.0),
        Some(10),
        Some(100),
        Some(Duration::from_secs(5)),
    )
    .with_history_dir(dir.path().to_path_buf());
    let server = McpServer::new(policy);

    // 1. initialize + tools/list
    let init = server
        .handle_request(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .await
        .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "celer");

    let list = server
        .handle_request(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .await
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);

    // 2. External host blocked by default-deny with GuardrailViolation
    let blocked_host = server
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "celer_dry_run",
                "arguments": { "url": "https://evil.example.com/api", "concurrency": 2 }
            }
        }))
        .await
        .unwrap();
    assert_eq!(blocked_host["result"]["isError"], true);
    assert_eq!(
        blocked_host["result"]["structuredContent"]["error_code"],
        "GuardrailViolation"
    );

    // 3. Exceeding startup max_rate ceiling blocked with GuardrailViolation
    let blocked_rate = server
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "celer_run",
                "arguments": { "url": "http://127.0.0.1:8080/", "rate": 5000.0, "duration": "1s" }
            }
        }))
        .await
        .unwrap();
    assert_eq!(blocked_rate["result"]["isError"], true);
    assert_eq!(
        blocked_rate["result"]["structuredContent"]["error_code"],
        "GuardrailViolation"
    );

    // 4. Exceeding startup max_concurrency blocked
    let blocked_conc = server
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "celer_dry_run",
                "arguments": { "url": "http://127.0.0.1:8080/", "concurrency": 50 }
            }
        }))
        .await
        .unwrap();
    assert_eq!(blocked_conc["result"]["isError"], true);
    assert_eq!(
        blocked_conc["result"]["structuredContent"]["error_code"],
        "GuardrailViolation"
    );

    // 5. celer_doctor returns OS & guardrail summary
    let doc = server
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "celer_doctor", "arguments": {} }
        }))
        .await
        .unwrap();
    assert_eq!(doc["result"]["isError"], false);
    assert!(
        doc["result"]["structuredContent"]["physical_cores"]
            .as_u64()
            .unwrap()
            >= 1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_live_tools_run_ping_compare_and_redact_secrets() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();
    let dir = TempDir::new().unwrap();

    let policy = McpPolicy::default().with_history_dir(dir.path().to_path_buf());
    let server = McpServer::new(policy);

    // 1. celer_ping
    let ping = server
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "celer_ping",
                "arguments": { "url": format!("http://{addr}/?token=secret_tok"), "count": 2 }
            }
        }))
        .await
        .unwrap();
    assert_eq!(ping["result"]["isError"], false);
    assert_eq!(ping["result"]["structuredContent"]["probes_succeeded"], 2);
    assert!(!ping.to_string().contains("secret_tok"));

    // 2. celer_run #1 (fast) + #2 (slow) -> verify compact response hygiene (no histogram_v2_b64)
    let r1 = server
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "celer_run",
                "arguments": {
                    "url": format!("http://{addr}/?delay=1ms"),
                    "headers": { "Authorization": "Bearer mcp_secret_123" },
                    "concurrency": 2,
                    "requests": 30
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(r1["result"]["isError"], false);
    assert!(!r1.to_string().contains("mcp_secret_123"));
    assert!(r1["result"]["structuredContent"]["report"]["latency"]["histogram_v2_b64"].is_null());
    assert!(r1["result"]["structuredContent"]["verdict_summary"].is_string());

    let r2 = server
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "celer_run",
                "arguments": {
                    "url": format!("http://{addr}/?delay=12ms"),
                    "concurrency": 2,
                    "requests": 30
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(r2["result"]["isError"], false);

    // 3. celer_compare @prev @last detects regression
    let cmp = server
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "celer_compare",
                "arguments": { "baseline": "@prev", "candidate": "@last" }
            }
        }))
        .await
        .unwrap();
    assert_eq!(cmp["result"]["isError"], false);
    assert_eq!(cmp["result"]["structuredContent"]["has_regression"], true);

    cancel.cancel();
    let _ = srv.await;
}
