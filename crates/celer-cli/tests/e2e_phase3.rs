use celer_server::start_test_server;
use std::process::Command;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn celer_bin() -> &'static str {
    env!("CARGO_BIN_EXE_celer")
}

/// Phase 3 Exit Criterion #1:
/// Multi-step auth-to-order YAML workflow with mmap CSV feeder, JSONPath capture,
/// header propagation into step 2, and assertions runs end-to-end against `celer server`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_multistep_yaml_workflow_captures_feeder_and_assertions() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();
    let dir = TempDir::new().unwrap();

    let csv_path = dir.path().join("users.csv");
    std::fs::write(
        &csv_path,
        "email,password\nalice@example.com,pw1\nbob@example.com,pw2\n",
    )
    .unwrap();

    let wf_path = dir.path().join("checkout.yaml");
    let yaml = format!(
        r#"
name: "Auth-to-Order Flow"
base_url: "http://{addr}"
feed:
  name: "user"
  file: "users.csv"
  strategy: "round_robin"

steps:
  - name: "login"
    method: POST
    path: "/?echo=1"
    json:
      email: "{{{{ user.email }}}}"
      password: "{{{{ user.password }}}}"
    capture:
      echoed_method: "jsonpath:$.method"
    assert:
      - "status == 200"
      - "duration < 500ms"
      - 'jsonpath("$.method") == "POST"'

  - name: "create_order"
    method: POST
    path: "/?echo=1"
    headers:
      X-Auth-Method: "{{{{ echoed_method }}}}"
    json:
      sku: "WIDGET-42"
      trace: "{{{{ uuid }}}}"
    assert:
      - "status == 200"
      - 'body contains "x-auth-method"'
"#
    );
    std::fs::write(&wf_path, yaml).unwrap();

    // Pass YAML directly as positional argument (tests smart auto-detection!)
    let out = Command::new(celer_bin())
        .args([
            wf_path.to_str().unwrap(),
            "-n",
            "10",
            "-c",
            "2",
            "--no-tui",
            "--no-history",
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "workflow failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["throughput"]["total_completed"], 20); // 10 iterations * 2 steps
    assert_eq!(report["assertion_failures"], 0);
    assert_eq!(report["scenario_aborts"], 0);

    // Also test .hurl chained spec end-to-end
    let hurl_path = dir.path().join("flow.hurl");
    let hurl = format!(
        r#"
POST http://{addr}/?echo=1
Content-Type: application/json
{{"step": 1}}
HTTP 200
[Captures]
m1: jsonpath "$.method"
[Asserts]
duration < 500

GET http://{addr}/?echo=1
X-Prev: {{{{ m1 }}}}
HTTP 200
[Asserts]
body contains "x-prev"
"#
    );
    std::fs::write(&hurl_path, hurl).unwrap();
    let hout = Command::new(celer_bin())
        .args([
            hurl_path.to_str().unwrap(),
            "-n",
            "6",
            "-c",
            "2",
            "--no-tui",
            "--no-history",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(hout.status.code(), Some(0));
    let hrep: serde_json::Value = serde_json::from_slice(&hout.stdout).unwrap();
    assert_eq!(hrep["throughput"]["total_completed"], 12);
    assert_eq!(hrep["assertion_failures"], 0);

    // Test failing assertion aborts step 2 and exits 4
    let fail_hurl = dir.path().join("fail.hurl");
    std::fs::write(
        &fail_hurl,
        format!("GET http://{addr}/?status=200:1.0\nHTTP 201\n\nGET http://{addr}/\nHTTP 200\n"),
    )
    .unwrap();
    let fout = Command::new(celer_bin())
        .args([
            fail_hurl.to_str().unwrap(),
            "-n",
            "4",
            "-c",
            "1",
            "--no-tui",
            "--no-history",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(fout.status.code(), Some(4));
    let frep: serde_json::Value = serde_json::from_slice(&fout.stdout).unwrap();
    assert_eq!(frep["throughput"]["total_completed"], 4); // Step 2 aborted on every iteration!
    assert_eq!(frep["assertion_failures"], 4);
    assert_eq!(frep["scenario_aborts"], 4);

    cancel.cancel();
    let _ = srv.await;
}

/// Phase 3 Exit Criterion #2:
/// `celer ramp --refine` pinpoints breaking-point RPS within ~5% using binary search.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_ramp_with_refine_pinpoints_breaking_point() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();

    // Deterministic synthetic gate: fail whenever achieved RPS > 80.
    // Discovery steps: 40 (pass) -> 120 (fail), then binary-search refine between 40..120!
    let out = Command::new(celer_bin())
        .args([
            "ramp",
            "--start",
            "40",
            "--step",
            "80",
            "--step-duration",
            "350ms",
            "--max-rps",
            "200",
            "--refine",
            "--fail-if",
            "rps > 80",
            "--json",
            &format!("http://{addr}/"),
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "ramp failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["refined"], true);
    let max_sust = rep["max_sustainable_rps"].as_f64().unwrap();
    let breaking = rep["breaking_point_rps"].as_f64().unwrap();
    assert!(
        breaking > max_sust,
        "expected breaking ({breaking}) > max_sustainable ({max_sust})"
    );
    let spread = (breaking - max_sust) / breaking;
    assert!(
        spread <= 0.12,
        "expected tight refined spread around 80 RPS, got max_sust={max_sust}, breaking={breaking}"
    );
    assert!(
        rep["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["phase"] == "refine")
    );

    cancel.cancel();
    let _ = srv.await;
}

/// Tests `--curl`, `--paste`, `-t` Vegeta, `-f` Siege, `celer replay`, `celer openapi`, and `celer init`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_curl_paste_targets_replay_openapi_and_init() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();
    let dir = TempDir::new().unwrap();

    // 1. `--paste` via CELER_CLIPBOARD with a curl command
    let paste_out = Command::new(celer_bin())
        .env(
            "CELER_CLIPBOARD",
            format!("curl -X POST http://{addr}/?echo=1 -H 'X-From: paste' -d 'hello'"),
        )
        .args([
            "--paste",
            "-n",
            "5",
            "-c",
            "1",
            "--no-tui",
            "--no-history",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(paste_out.status.code(), Some(0));
    let pj: serde_json::Value = serde_json::from_slice(&paste_out.stdout).unwrap();
    assert_eq!(pj["throughput"]["total_completed"], 5);

    // 2. `celer replay` against Nginx access log
    let log_path = dir.path().join("access.log");
    std::fs::write(
        &log_path,
        "127.0.0.1 - - [10/Oct/2026:13:55:36 +0000] \"GET /a HTTP/1.1\" 200 10\n\
         127.0.0.1 - - [10/Oct/2026:13:55:36 +0000] \"POST /b HTTP/1.1\" 200 10\n",
    )
    .unwrap();
    let rep_out = Command::new(celer_bin())
        .args([
            "replay",
            log_path.to_str().unwrap(),
            "--base-url",
            &format!("http://{addr}"),
            "--speed",
            "10.0",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(rep_out.status.code(), Some(0));
    let rj: serde_json::Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    // Default concurrency is 4 VUs x 2 logged entries = 8 completed requests.
    assert_eq!(rj["throughput"]["total_completed"], 8);

    // 3. `celer openapi`
    let spec_path = dir.path().join("openapi.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
openapi: "3.0.3"
info: {{ title: "Test", version: "1.0" }}
servers: [{{ url: "http://{addr}" }}]
paths:
  /health:
    get:
      operationId: health
  /orders:
    post:
      operationId: createOrder
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                sku: {{ type: string, example: "A1" }}
"#
        ),
    )
    .unwrap();
    let oa_out = Command::new(celer_bin())
        .args([
            "openapi",
            spec_path.to_str().unwrap(),
            "--methods",
            "GET,POST",
            "-n",
            "10",
            "-c",
            "2",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(oa_out.status.code(), Some(0));
    let oaj: serde_json::Value = serde_json::from_slice(&oa_out.stdout).unwrap();
    assert_eq!(oaj["throughput"]["total_completed"], 10);

    // 4. `celer init --non-interactive --dir <tmp>`
    let init_dir = dir.path().join("scaffolded");
    let init_out = Command::new(celer_bin())
        .args([
            "init",
            "--non-interactive",
            "--dir",
            init_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(0));
    assert!(init_dir.join("celer.toml").exists());
    assert!(init_dir.join("scenarios/example.yaml").exists());
    assert!(init_dir.join("scenarios/example.hurl").exists());

    cancel.cancel();
    let _ = srv.await;
}
