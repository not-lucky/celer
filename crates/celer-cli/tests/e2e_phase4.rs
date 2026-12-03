use celer_server::start_test_server;
use std::io::Write;
use std::net::TcpListener as StdTcpListener;
use std::process::{Command, Stdio};
use tokio_util::sync::CancellationToken;

fn celer_bin() -> &'static str {
    env!("CARGO_BIN_EXE_celer")
}

/// Phase 4 Exit Criterion #1 (E2E multi-process):
/// 3 real `celer cluster worker` processes connect to `celer cluster run --workers 3`
/// and merge lossless V2 histograms against `celer server`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cluster_three_worker_processes_and_mcp_stdio() {
    let cancel = CancellationToken::new();
    let (target_addr, srv) = start_test_server(cancel.clone()).await.unwrap();

    // Pick a free ephemeral port for the coordinator listener
    let free_port = {
        let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let coord_addr = format!("127.0.0.1:{free_port}");

    let coord_child = Command::new(celer_bin())
        .args([
            "cluster",
            "run",
            "--listen",
            &coord_addr,
            "--workers",
            "3",
            "--token",
            "e2e-tok",
            "--partition",
            "equal",
            "--wait-timeout",
            "10s",
            "-n",
            "90",
            "-c",
            "6",
            "--no-tui",
            "--no-history",
            "--json",
            &format!("http://{target_addr}/"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Give coordinator a brief moment to bind
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    let mut worker_children = Vec::new();
    for i in 0..3 {
        let wc = Command::new(celer_bin())
            .args([
                "cluster",
                "worker",
                "--coordinator",
                &coord_addr,
                "--worker-id",
                &format!("proc-w{i}"),
                "--token",
                "e2e-tok",
                "--threads",
                "1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        worker_children.push(wc);
    }

    let coord_out = coord_child.wait_with_output().unwrap();
    for mut wc in worker_children {
        let st = wc.wait().unwrap();
        assert!(st.success(), "worker exited with {st:?}");
    }

    assert_eq!(
        coord_out.status.code(),
        Some(0),
        "cluster coordinator failed: stderr={}",
        String::from_utf8_lossy(&coord_out.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&coord_out.stdout).unwrap();
    assert_eq!(rep["schema_version"], 1);
    assert_eq!(rep["throughput"]["total_completed"], 90);
    assert!(rep["latency"]["histogram_v2_b64"].is_string());

    // Phase 4 Exit Criterion #2 (E2E stdio MCP process):
    let mut mcp = Command::new(celer_bin())
        .args(["mcp", "--allow-host", "127.0.0.1", "--max-rate", "500"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp.stdin.take().unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"celer_dry_run","arguments":{{"url":"https://blocked.example.com/"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"celer_doctor","arguments":{{}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = mcp.wait_with_output().unwrap();
    assert_eq!(mcp_out.status.code(), Some(0));
    let lines: Vec<serde_json::Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "celer");
    assert_eq!(
        lines[1]["result"]["structuredContent"]["error_code"],
        "GuardrailViolation"
    );
    assert_eq!(lines[2]["result"]["isError"], false);

    cancel.cancel();
    let _ = srv.await;
}
