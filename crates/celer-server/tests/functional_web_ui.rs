use celer_core::{Guardrails, LiveControl, LiveSnapshot, MetricsSink};
use celer_server::WebUiHub;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

async fn http_raw(addr: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn web_ui_serves_offline_html_enforces_control_guardrails_and_records_bookmarks() {
    let control = LiveControl::new(100.0, 10);
    let guardrails = Guardrails {
        max_rate: Some(150.0),
        ..Default::default()
    };

    // 1. Read-only mode (allow_control = false) rejects /api/control with 403
    let ro_hub = WebUiHub::new(control.clone(), guardrails.clone(), false);
    let cancel1 = CancellationToken::new();
    let (addr1, h1) = ro_hub
        .spawn_server("127.0.0.1:0".parse().unwrap(), cancel1.clone())
        .await
        .unwrap();

    let index = http_raw(
        addr1,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(index.contains("200 OK"));
    assert!(index.contains("Celer Live Web UI"));
    assert!(index.contains("/ws/metrics"));
    assert!(!index.contains("https://cdn"));

    let body = r#"{"target_rps":120.0}"#;
    let denied = http_raw(
        addr1,
        &format!(
            "POST /api/control HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(denied.contains("403 Forbidden"));
    cancel1.cancel();
    let _ = h1.await;

    // 2. Control-enabled mode clamps to Guardrails::max_rate and records bookmarks
    let rw_hub = WebUiHub::new(control.clone(), guardrails, true);
    rw_hub.on_snapshot(&LiveSnapshot {
        elapsed_secs: 4.2,
        interval_rps: 98.0,
        ..Default::default()
    });
    let cancel2 = CancellationToken::new();
    let (addr2, h2) = rw_hub
        .spawn_server("127.0.0.1:0".parse().unwrap(), cancel2.clone())
        .await
        .unwrap();

    let body2 = r#"{"target_rps":500.0}"#;
    let ok = http_raw(
        addr2,
        &format!(
            "POST /api/control HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
            body2.len()
        ),
    )
    .await;
    assert!(ok.contains("200 OK"));
    assert!((control.target_rps() - 150.0).abs() < 0.1);

    let bm_body = r#"{"label":"canary-rollout"}"#;
    let bm_resp = http_raw(
        addr2,
        &format!(
            "POST /api/bookmark HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bm_body}",
            bm_body.len()
        ),
    )
    .await;
    assert!(bm_resp.contains("200 OK"));
    let bms = control.bookmarks();
    assert_eq!(bms.len(), 1);
    assert_eq!(bms[0].label, "canary-rollout");

    cancel2.cancel();
    let _ = h2.await;
}
