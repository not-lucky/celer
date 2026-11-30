use celer_core::{EXIT_GATE_FAILED, EXIT_OK, EXIT_USAGE_OR_GUARDRAIL, REPORT_SCHEMA_VERSION};
use celer_server::start_test_server;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio_util::sync::CancellationToken;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn celer_bin() -> &'static str {
    env!("CARGO_BIN_EXE_celer")
}

fn unique_temp_path(suffix: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("celer_e2e_{}_{}_{}", std::process::id(), n, suffix))
}

#[test]
fn e2e_doctor_text_and_json() {
    let out_text = Command::new(celer_bin())
        .arg("doctor")
        .output()
        .expect("failed to execute celer doctor");
    assert_eq!(out_text.status.code(), Some(EXIT_OK));
    let stdout = String::from_utf8_lossy(&out_text.stdout);
    assert!(stdout.contains("celer doctor"));
    assert!(stdout.contains("Open File Descriptors"));

    let out_json = Command::new(celer_bin())
        .args(["doctor", "--json"])
        .output()
        .expect("failed to execute celer doctor --json");
    assert_eq!(out_json.status.code(), Some(EXIT_OK));
    let doc: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert!(doc["os"].is_string());
    assert!(doc["checks"].as_array().unwrap().len() >= 6);
}

#[test]
fn e2e_dry_run_and_secret_redaction() {
    let out = Command::new(celer_bin())
        .args([
            "--dry-run",
            "--json",
            "-H",
            "Authorization: Bearer super_secret_token",
            "-H",
            "X-Public: visible",
            "http://127.0.0.1:8080/v1/items?api_key=leak_me&page=1",
        ])
        .output()
        .expect("failed to execute celer --dry-run");
    assert_eq!(out.status.code(), Some(EXIT_OK));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("super_secret_token"));
    assert!(!stdout.contains("leak_me"));
    assert!(stdout.contains("[REDACTED]"));
    assert!(stdout.contains("visible"));
    assert!(stdout.contains("page=1"));

    // --show-secrets opts out of redaction
    let out_unredacted = Command::new(celer_bin())
        .args([
            "--dry-run",
            "--show-secrets",
            "-H",
            "Authorization: Bearer super_secret_token",
            "http://127.0.0.1:8080/v1/items?api_key=leak_me",
        ])
        .output()
        .expect("failed to execute celer --dry-run --show-secrets");
    assert_eq!(out_unredacted.status.code(), Some(EXIT_OK));
    let stdout2 = String::from_utf8_lossy(&out_unredacted.stdout);
    assert!(stdout2.contains("super_secret_token"));
    assert!(stdout2.contains("leak_me"));
}

#[test]
fn e2e_guardrail_blocks_unallowlisted_host_with_exit_2() {
    let out = Command::new(celer_bin())
        .args([
            "--allow-host",
            "localhost",
            "-n",
            "5",
            "https://blocked.example.com/health",
        ])
        .output()
        .expect("failed to execute celer");
    assert_eq!(out.status.code(), Some(EXIT_USAGE_OR_GUARDRAIL));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("guardrail violation"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_run_json_out_file_and_threshold_gates() {
    let cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(cancel.clone()).await.unwrap();

    let out_json_path = unique_temp_path("report.json");
    let target_ok = format!("http://{addr}/?size=64");
    let out = Command::new(celer_bin())
        .args([
            "-n",
            "100",
            "-c",
            "4",
            "--threads",
            "2",
            "--json",
            "--out-json",
            out_json_path.to_str().unwrap(),
            &target_ok,
        ])
        .output()
        .expect("failed to run celer");
    assert_eq!(
        out.status.code(),
        Some(EXIT_OK),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["schema_version"], REPORT_SCHEMA_VERSION);
    assert_eq!(report["throughput"]["total_completed"], 100);
    assert_eq!(report["status_codes"]["200"], 100);
    assert_eq!(report["verdict"]["passed"], true);

    let file_report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&out_json_path).unwrap()).unwrap();
    assert_eq!(file_report["throughput"]["total_completed"], 100);
    let _ = std::fs::remove_file(&out_json_path);

    // Threshold failure triggers EXIT_GATE_FAILED (4)
    let target_500 = format!("http://{addr}/?status=500");
    let out_fail = Command::new(celer_bin())
        .args([
            "-n",
            "20",
            "-c",
            "2",
            "--threads",
            "1",
            "--fail-if",
            "error_rate > 10%",
            &target_500,
        ])
        .output()
        .expect("failed to run celer with --fail-if");
    assert_eq!(out_fail.status.code(), Some(EXIT_GATE_FAILED));

    // Ping subcommand works end-to-end
    let out_ping = Command::new(celer_bin())
        .args(["ping", "-n", "2", "--json", &target_ok])
        .output()
        .expect("failed to run celer ping");
    assert_eq!(out_ping.status.code(), Some(EXIT_OK));
    let samples: serde_json::Value = serde_json::from_slice(&out_ping.stdout).unwrap();
    assert_eq!(samples.as_array().unwrap().len(), 2);
    assert_eq!(samples[0]["status_code"], 200);

    cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_celer_toml_profile_and_guardrail_tightening() {
    let cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(cancel.clone()).await.unwrap();

    let cfg_path = unique_temp_path("celer.toml");
    std::fs::write(
        &cfg_path,
        r#"
[guardrails]
allow_hosts = ["127.0.0.1", "localhost"]
max_concurrency = 4

[profiles.smoke]
concurrency = 2
requests = 20
engine = "lean"
"#,
    )
    .unwrap();

    let target = format!("http://{addr}/");

    // 1. Named profile runs cleanly
    let out_smoke = Command::new(celer_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--profile",
            "smoke",
            "--threads",
            "1",
            "--json",
            &target,
        ])
        .output()
        .expect("failed to run celer with --profile smoke");
    assert_eq!(out_smoke.status.code(), Some(EXIT_OK));
    let report: serde_json::Value = serde_json::from_slice(&out_smoke.stdout).unwrap();
    assert_eq!(report["throughput"]["total_completed"], 20);

    // 2. CLI cannot widen celer.toml guardrail without --override-guardrails
    let out_blocked = Command::new(celer_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "-c",
            "10",
            "-n",
            "10",
            &target,
        ])
        .output()
        .expect("failed to run celer guardrail check");
    assert_eq!(out_blocked.status.code(), Some(EXIT_USAGE_OR_GUARDRAIL));

    // 3. Explicit --override-guardrails permits widening
    let out_override = Command::new(celer_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--override-guardrails",
            "-c",
            "10",
            "-n",
            "20",
            "--threads",
            "2",
            &target,
        ])
        .output()
        .expect("failed to run celer --override-guardrails");
    assert_eq!(out_override.status.code(), Some(EXIT_OK));

    let _ = std::fs::remove_file(&cfg_path);
    cancel.cancel();
    let _ = srv_handle.await;
}

#[test]
fn e2e_invalid_cli_usage_returns_exit_2() {
    let missing_url = Command::new(celer_bin())
        .output()
        .expect("failed to execute celer");
    assert_eq!(missing_url.status.code(), Some(EXIT_USAGE_OR_GUARDRAIL));

    let bad_threshold = Command::new(celer_bin())
        .args(["--fail-if", "not_valid_expr", "http://127.0.0.1:8080/"])
        .output()
        .expect("failed to execute celer");
    assert_eq!(bad_threshold.status.code(), Some(EXIT_USAGE_OR_GUARDRAIL));
}
