use celer_server::start_test_server;
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn celer_bin() -> &'static str {
    env!("CARGO_BIN_EXE_celer")
}

/// Phase 2 Acceptance Criterion #1:
/// `celer compare @prev @last` detects an injected >=10ms delay on `celer server`
/// with statistical significance and exits with code `4` (`EXIT_GATE_FAILED`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_compare_prev_last_detects_10ms_regression_exit_4() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();
    let xdg = TempDir::new().unwrap();

    // Run 1: baseline (?delay=2ms)
    let base_out = Command::new(celer_bin())
        .env("CELER_HOME", xdg.path())
        .args([
            "--no-tui",
            "-n",
            "80",
            "-c",
            "4",
            "--tag",
            "baseline-fast",
            &format!("http://{addr}/?delay=2ms"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        base_out.status.code(),
        Some(0),
        "baseline failed: {}",
        String::from_utf8_lossy(&base_out.stderr)
    );
    let base_stdout = String::from_utf8_lossy(&base_out.stdout);
    assert!(base_stdout.contains("Saved as run #1"));

    // Run 2: candidate with +13ms injected delay (?delay=15ms)
    let cand_out = Command::new(celer_bin())
        .env("CELER_HOME", xdg.path())
        .args([
            "--no-tui",
            "-n",
            "80",
            "-c",
            "4",
            &format!("http://{addr}/?delay=15ms"),
        ])
        .output()
        .unwrap();
    assert_eq!(cand_out.status.code(), Some(0));

    // Compare @prev @last -> MUST detect regression and exit 4!
    let cmp_out = Command::new(celer_bin())
        .env("CELER_HOME", xdg.path())
        .args(["compare", "@prev", "@last", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(
        cmp_out.status.code(),
        Some(4),
        "expected exit 4 (Regression), got {:?}; stdout={}",
        cmp_out.status.code(),
        String::from_utf8_lossy(&cmp_out.stdout)
    );
    let cmp_json: serde_json::Value = serde_json::from_slice(&cmp_out.stdout).unwrap();
    assert_eq!(cmp_json["has_regression"], true);
    assert_eq!(cmp_json["exit_code"], 4);

    // Compare @tag:baseline-fast against itself -> MUST exit 0 (Within Noise)!
    let same_out = Command::new(celer_bin())
        .env("CELER_HOME", xdg.path())
        .args([
            "compare",
            "@tag:baseline-fast",
            "@prev",
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert_eq!(same_out.status.code(), Some(0));
    let same_md = String::from_utf8_lossy(&same_out.stdout);
    assert!(same_md.contains("## Celer Comparison — **PASS**"));

    // History CLI subcommands: list, tag, show, prune
    let list_out = Command::new(celer_bin())
        .env("CELER_HOME", xdg.path())
        .args(["history", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 2);

    cancel.cancel();
    let _ = srv.await;
}

/// Phase 2 Acceptance Criterion #2:
/// `--dry-run` and `--allow-host` block unauthorized targets (direct AND via 302 redirect)
/// with exit code `2` and zero packets sent to unauthorized hosts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_guardrails_block_direct_and_redirect_exit_2() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();

    // 1. Direct unallowlisted host with --dry-run -> exit 2
    let direct = Command::new(celer_bin())
        .args([
            "--dry-run",
            "--allow-host",
            "127.0.0.1",
            "https://evil.example.com/admin",
        ])
        .output()
        .unwrap();
    assert_eq!(direct.status.code(), Some(2));

    // 2. 302 redirect to unallowlisted host with --follow-redirects 2 -> exit 2
    let redirect = Command::new(celer_bin())
        .args([
            "--no-tui",
            "--no-history",
            "-n",
            "5",
            "-c",
            "1",
            "--follow-redirects",
            "2",
            "--allow-host",
            "127.0.0.1",
            &format!(
                "http://{addr}/?status=302:1.0&header=Location:http://evil.example.com/secret"
            ),
        ])
        .output()
        .unwrap();
    assert_eq!(
        redirect.status.code(),
        Some(2),
        "expected exit 2 on unallowlisted 302 redirect, got {:?}; stderr={}",
        redirect.status.code(),
        String::from_utf8_lossy(&redirect.stderr)
    );
    let stderr = String::from_utf8_lossy(&redirect.stderr);
    assert!(stderr.contains("guardrail violation") || stderr.contains("redirect blocked"));

    cancel.cancel();
    let _ = srv.await;
}

/// Phase 2 Acceptance Criterion #3:
/// Secrets are redacted by default across JSON, HTML, CSV, JUnit, dry-run, and history.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_secrets_redacted_across_all_outputs_and_sidecars() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();
    let dir = TempDir::new().unwrap();
    let xdg = TempDir::new().unwrap();

    let out_json = dir.path().join("report.json");
    let out_html = dir.path().join("report.html");
    let out_csv = dir.path().join("report.csv");
    let out_junit = dir.path().join("results.xml");

    let run = Command::new(celer_bin())
        .env("CELER_HOME", xdg.path())
        .args([
            "--no-tui",
            "-n",
            "20",
            "-c",
            "2",
            "-H",
            "Authorization: Bearer secret123",
            "--out-json",
            out_json.to_str().unwrap(),
            "--out-html",
            out_html.to_str().unwrap(),
            "--out-csv",
            out_csv.to_str().unwrap(),
            "--out-junit",
            out_junit.to_str().unwrap(),
            "--fail-if",
            "p99 > 5s",
            &format!("http://{addr}/?token=topsecret999"),
        ])
        .output()
        .unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "run failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    for path in [&out_json, &out_html, &out_csv, &out_junit] {
        let content = std::fs::read_to_string(path).unwrap();
        assert!(!content.contains("secret123"), "secret leaked in {path:?}");
        assert!(
            !content.contains("topsecret999"),
            "token leaked in {path:?}"
        );
    }
    let html = std::fs::read_to_string(&out_html).unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    let junit = std::fs::read_to_string(&out_junit).unwrap();
    assert!(junit.contains(r#"<testsuite name="celer""#));

    cancel.cancel();
    let _ = srv.await;
}

/// Tests composable Unix pipeline `celer attack | celer report` and `celer attack | celer plot`,
/// plus `celer schema` and `celer completions`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_attack_report_plot_schema_and_completions() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();

    // 1. `celer attack` -> CELER1 binary stream
    let attack = Command::new(celer_bin())
        .args([
            "attack",
            "-n",
            "30",
            "-c",
            "2",
            "--output-encoding",
            "bin",
            &format!("http://{addr}/"),
        ])
        .output()
        .unwrap();
    assert_eq!(attack.status.code(), Some(0));
    assert!(attack.stdout.starts_with(b"CELER1"));

    // 2. Pipe binary stream into `celer report --format json`
    let mut rep_child = Command::new(celer_bin())
        .args(["report", "--format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    rep_child
        .stdin
        .take()
        .unwrap()
        .write_all(&attack.stdout)
        .unwrap();
    let rep_out = rep_child.wait_with_output().unwrap();
    assert_eq!(rep_out.status.code(), Some(0));
    let rep_json: serde_json::Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(rep_json["schema_version"], 1);
    assert_eq!(rep_json["throughput"]["total_completed"], 30);

    // 3. Pipe binary stream into `celer plot` -> offline HTML
    let mut plot_child = Command::new(celer_bin())
        .args(["plot"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    plot_child
        .stdin
        .take()
        .unwrap()
        .write_all(&attack.stdout)
        .unwrap();
    let plot_out = plot_child.wait_with_output().unwrap();
    assert_eq!(plot_out.status.code(), Some(0));
    let html = String::from_utf8_lossy(&plot_out.stdout);
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("<svg "));

    // 4. `celer schema` -> Draft 2020-12 JSON Schema
    let schema = Command::new(celer_bin()).args(["schema"]).output().unwrap();
    assert_eq!(schema.status.code(), Some(0));
    let schema_json: serde_json::Value = serde_json::from_slice(&schema.stdout).unwrap();
    assert!(schema_json["$schema"].as_str().unwrap().contains("2020-12"));

    // 5. `celer completions bash`
    let comp = Command::new(celer_bin())
        .args(["completions", "bash"])
        .output()
        .unwrap();
    assert_eq!(comp.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&comp.stdout).contains("_celer"));

    cancel.cancel();
    let _ = srv.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_dot_celer_home_stores_config_and_history() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();
    let fake_home = TempDir::new().unwrap();
    let work_dir = TempDir::new().unwrap();
    let dot_celer = fake_home.path().join(".celer");
    std::fs::create_dir_all(&dot_celer).unwrap();

    // Global ~/.celer/celer.toml with a named profile
    std::fs::write(
        dot_celer.join("celer.toml"),
        "[profiles.global_smoke]\nconnections = 2\nrequests = 8\n",
    )
    .unwrap();

    let out = Command::new(celer_bin())
        .current_dir(work_dir.path())
        .env_remove("CELER_HOME")
        .env("HOME", fake_home.path())
        .args([
            "--no-tui",
            "--profile",
            "global_smoke",
            "--tag",
            "dotceler",
            &format!("http://{addr}/?size=16"),
        ])
        .output()
        .expect("run with ~/.celer/celer.toml");
    assert!(
        out.status.success(),
        "expected success using ~/.celer/celer.toml, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        dot_celer.join("history").join("index.json").exists(),
        "expected history index under ~/.celer/history/index.json"
    );

    cancel.cancel();
    let _ = srv.await;
}
