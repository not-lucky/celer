use celer_server::start_test_server;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

async fn raw_http1_request(addr: std::net::SocketAddr, req: &str) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();

    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let header_text = String::from_utf8_lossy(&buf[..sep]).into_owned();
    let body = buf[sep + 4..].to_vec();
    let status: u16 = header_text
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, header_text, body)
}

#[tokio::test]
async fn server_size_delay_status_headers_and_echo() {
    let cancel = CancellationToken::new();
    let (addr, handle) = start_test_server(cancel.clone()).await.unwrap();

    // 1. Default endpoint returns 200 "ok\n"
    let (status, _, body) = raw_http1_request(
        addr,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"ok\n");

    // 2. ?size=N returns exact zero-copy slice length
    let (status, _, body) = raw_http1_request(
        addr,
        "GET /payload?size=4096 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body.len(), 4096);

    // 3. ?delay=40ms injects delay
    let t0 = Instant::now();
    let (status, _, _) = raw_http1_request(
        addr,
        "GET /slow?delay=40ms HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    assert!(t0.elapsed() >= Duration::from_millis(30));

    // 4. ?status=503 injects deterministic status
    let (status, _, _) = raw_http1_request(
        addr,
        "GET /fault?status=503 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 503);

    // 5. ?header=K:V injects repeatable custom response headers
    let (status, headers, _) = raw_http1_request(
        addr,
        "GET /hdr?header=X-One:alpha&header=X-Two:beta HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    let lower = headers.to_ascii_lowercase();
    assert!(lower.contains("x-one: alpha"));
    assert!(lower.contains("x-two: beta"));

    // 6. ?echo=1 returns JSON with method, path, headers, and body
    let payload = "{\"hello\":\"celer\"}";
    let req = format!(
        "POST /v1/echo?echo=1 HTTP/1.1\r\nHost: localhost\r\nX-Trace: 42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    let (status, _, body) = raw_http1_request(addr, &req).await;
    assert_eq!(status, 200);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["method"], "POST");
    assert_eq!(json["path"], "/v1/echo");
    assert_eq!(json["body_utf8"], payload);
    assert_eq!(json["body_len"], payload.len());

    cancel.cancel();
    let _ = handle.await;
}
