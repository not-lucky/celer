use bytes::Bytes;
use celer_core::{
    ArrivalDistribution, CelerError, EXIT_GATE_FAILED, EXIT_OK, EXIT_USAGE_OR_GUARDRAIL,
    EngineMode, Guardrails, LiveControl, LoadEngine, LoadModel, LoadStage, NoopMetricsSink,
    ProtocolConfig, RunConfig, ScenarioPlan, StageInterpolation, StageUnit, ThresholdRule,
    TransportErrorKind, WorkerModel,
};
use celer_engine::{CelerEngine, resolve_engine_mode, run_single_ping_probe};
use celer_server::start_test_server;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

#[tokio::test]
async fn exact_count_and_status_lean_http1() {
    let srv_cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    let url = Url::parse(&format!("http://{addr}/?size=64")).unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();

    let config = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 8,
            think_time: None,
        },
        engine_mode: EngineMode::LeanHttp1,
        threads: Some(2),
        duration: None,
        max_requests: Some(500),
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &config,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(report.throughput.total_completed, 500);
    assert_eq!(report.throughput.total_succeeded, 500);
    assert_eq!(report.status_codes.get(&200), Some(&500));
    assert!(report.phases.connections_reused > 0);
    assert!(report.verdict.passed);

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn lean_http1_pipelining_batch_execution() {
    let srv_cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    let url = Url::parse(&format!("http://{addr}/?size=16")).unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();

    let config = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 4,
            think_time: None,
        },
        engine_mode: EngineMode::LeanHttp1,
        threads: Some(2),
        duration: None,
        max_requests: Some(200),
        protocol: ProtocolConfig {
            pipeline: 4,
            ..Default::default()
        },
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &config,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(report.throughput.total_completed, 200);
    assert_eq!(report.status_codes.get(&200), Some(&200));

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn lean_http1_chunked_encoding_and_disable_keepalive() {
    // Minimal raw TCP server returning Transfer-Encoding: chunked + Connection: close.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_cancel = CancellationToken::new();
    let cancel_clone = srv_cancel.clone();

    let srv_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_clone.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut sock, _)) = res else { continue; };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = sock.read(&mut buf).await;
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Transfer-Encoding: chunked\r\n",
                            "Connection: close\r\n",
                            "\r\n",
                            "5\r\nhello\r\n",
                            "6\r\n celer\r\n",
                            "0\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });

    let url = Url::parse(&format!("http://{addr}/chunked")).unwrap();
    let plan =
        ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), false)
            .unwrap();

    let config = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 2,
            think_time: None,
        },
        engine_mode: EngineMode::LeanHttp1,
        threads: Some(1),
        duration: None,
        max_requests: Some(20),
        protocol: ProtocolConfig {
            keep_alive: false,
            ..Default::default()
        },
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &config,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(report.throughput.total_completed, 20);
    assert_eq!(report.status_codes.get(&200), Some(&20));
    assert_eq!(report.phases.connections_reused, 0);
    assert_eq!(report.phases.connections_created, 20);

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn hyper_http2_conformance() {
    let srv_cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    let url = Url::parse(&format!("http://{addr}/?size=32")).unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();

    let config = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 4,
            think_time: None,
        },
        engine_mode: EngineMode::Hyper,
        threads: Some(2),
        duration: None,
        max_requests: Some(100),
        protocol: ProtocolConfig {
            http2: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &config,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(report.throughput.total_completed, 100);
    assert_eq!(report.status_codes.get(&200), Some(&100));
    assert_eq!(report.metadata.protocol, "HTTP/2");

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn post_request_with_headers_and_body_echo() {
    let srv_cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    let url = Url::parse(&format!("http://{addr}/v1/orders?echo=1")).unwrap();
    let headers = vec![
        ("Content-Type".into(), "application/json".into()),
        ("X-Order-Source".into(), "celer-test".into()),
    ];
    let body = Bytes::from_static(b"{\"sku\":\"WIDGET-42\",\"qty\":2}");
    let plan = ScenarioPlan::single_request(http::Method::POST, url, headers, body, true).unwrap();

    let config = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 2,
            think_time: None,
        },
        engine_mode: EngineMode::LeanHttp1,
        threads: Some(1),
        duration: None,
        max_requests: Some(25),
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &config,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(report.throughput.total_completed, 25);
    assert_eq!(report.status_codes.get(&200), Some(&25));
    assert!(report.throughput.bytes_received > 25 * 50);

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn warmup_phase_warms_connections_before_measurement() {
    let srv_cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    let url = Url::parse(&format!("http://{addr}/")).unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();

    let config = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 2,
            think_time: None,
        },
        engine_mode: EngineMode::LeanHttp1,
        threads: Some(1),
        warmup: Duration::from_millis(200),
        duration: Some(Duration::from_millis(300)),
        max_requests: None,
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &config,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert!(report.throughput.total_completed > 0);
    assert!(
        report.phases.connection_reuse_ratio > 0.8,
        "expected warmed connections to be reused, got {:.2}",
        report.phases.connection_reuse_ratio
    );

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn co_correction_captures_stall_queueing_delay() {
    let srv_cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    let url = Url::parse(&format!("http://{addr}/?delay=100ms")).unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();

    let config = RunConfig {
        load_model: LoadModel::OpenLoop {
            rate_rps: 40.0,
            distribution: ArrivalDistribution::Uniform,
            max_in_flight: 2,
        },
        engine_mode: EngineMode::LeanHttp1,
        threads: Some(1),
        duration: Some(Duration::from_millis(600)),
        max_requests: None,
        co_correction: true,
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &config,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let co = report
        .latency
        .co_corrected
        .as_ref()
        .expect("CO-corrected histogram must be present in open-loop mode");
    assert!(
        co.p99_ms >= report.latency.raw.p99_ms,
        "CO-corrected p99 ({:.2}ms) should be >= raw p99 ({:.2}ms)",
        co.p99_ms,
        report.latency.raw.p99_ms
    );

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn open_loop_poisson_and_staged_profiles() {
    let srv_cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    let url = Url::parse(&format!("http://{addr}/")).unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();

    // Poisson open-loop with deterministic seed
    let poisson_cfg = RunConfig {
        load_model: LoadModel::OpenLoop {
            rate_rps: 100.0,
            distribution: ArrivalDistribution::Poisson,
            max_in_flight: 32,
        },
        engine_mode: EngineMode::LeanHttp1,
        threads: Some(1),
        duration: Some(Duration::from_millis(300)),
        seed: Some(42),
        ..Default::default()
    };
    let engine = CelerEngine::new();
    let rep_poisson = engine
        .run(
            &poisson_cfg,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(rep_poisson.throughput.total_completed > 0);
    assert!(rep_poisson.latency.co_corrected.is_some());

    // Staged RPS ramp
    let staged_cfg = RunConfig {
        load_model: LoadModel::Staged {
            stages: vec![
                LoadStage {
                    duration: Duration::from_millis(200),
                    target: 40.0,
                    interpolation: StageInterpolation::Linear,
                },
                LoadStage {
                    duration: Duration::from_millis(200),
                    target: 80.0,
                    interpolation: StageInterpolation::Step,
                },
            ],
            mode: StageUnit::Rps,
        },
        engine_mode: EngineMode::LeanHttp1,
        threads: Some(1),
        duration: None,
        ..Default::default()
    };
    let rep_staged = engine
        .run(
            &staged_cfg,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(rep_staged.throughput.total_completed > 0);

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn threshold_gates_and_fault_injection_errors() {
    let srv_cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    // 1. Failing threshold on injected HTTP 500
    let url_500 = Url::parse(&format!("http://{addr}/?status=500")).unwrap();
    let plan_500 =
        ScenarioPlan::single_request(http::Method::GET, url_500, Vec::new(), Bytes::new(), true)
            .unwrap();
    let cfg_500 = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 2,
            think_time: None,
        },
        threads: Some(1),
        duration: None,
        max_requests: Some(20),
        thresholds: vec![ThresholdRule::parse("error_rate > 10%").unwrap()],
        ..Default::default()
    };
    let engine = CelerEngine::new();
    let rep_500 = engine
        .run(
            &cfg_500,
            &plan_500,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(rep_500.status_codes.get(&500), Some(&20));
    assert_eq!(rep_500.verdict.exit_code, EXIT_GATE_FAILED);
    assert!(!rep_500.verdict.passed);

    // 2. Request timeout categorization
    let url_slow = Url::parse(&format!("http://{addr}/?delay=2s")).unwrap();
    let plan_slow =
        ScenarioPlan::single_request(http::Method::GET, url_slow, Vec::new(), Bytes::new(), true)
            .unwrap();
    let cfg_timeout = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 1,
            think_time: None,
        },
        threads: Some(1),
        duration: None,
        max_requests: Some(2),
        timeout: Duration::from_millis(80),
        ..Default::default()
    };
    let rep_to = engine
        .run(
            &cfg_timeout,
            &plan_slow,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(rep_to.errors.get(&TransportErrorKind::Timeout), Some(&2));

    // 3. Single ping probe records full fresh-connection phases
    let url_ok = Url::parse(&format!("http://{addr}/?size=32")).unwrap();
    let plan_ok =
        ScenarioPlan::single_request(http::Method::GET, url_ok, Vec::new(), Bytes::new(), false)
            .unwrap();
    let ping_sample = run_single_ping_probe(&RunConfig::default(), &plan_ok, 1)
        .await
        .unwrap();
    assert_eq!(ping_sample.status_code, Some(200));
    assert!(!ping_sample.phases.connection_reused);
    assert!(ping_sample.completed_at_ns > 0);
    assert_eq!(EXIT_OK, 0);

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn prompt_drain_teardown_records_cancelled_on_drain() {
    let srv_cancel = CancellationToken::new();
    let (addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    let url = Url::parse(&format!("http://{addr}/?delay=30s")).unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();

    let config = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 2,
            think_time: None,
        },
        engine_mode: EngineMode::LeanHttp1,
        threads: Some(1),
        duration: Some(Duration::from_millis(300)),
        drain_timeout: Duration::from_millis(300),
        timeout: Duration::from_secs(60),
        ..Default::default()
    };

    let started = Instant::now();
    let engine = CelerEngine::new();
    let report = engine
        .run(
            &config,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(3),
        "drain teardown took too long: {elapsed:?}"
    );
    assert!(
        report
            .errors
            .get(&TransportErrorKind::CancelledOnDrain)
            .copied()
            .unwrap_or(0)
            >= 1,
        "expected CancelledOnDrain error to be recorded"
    );

    srv_cancel.cancel();
    let _ = srv_handle.await;
}

#[tokio::test]
async fn guardrails_and_engine_auto_selection_validation() {
    let url = Url::parse("https://blocked.example.com/v1").unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();

    // Auto selects LeanHttp1 for static HTTP/1.1
    let mut cfg = RunConfig::default();
    assert_eq!(
        resolve_engine_mode(&cfg, &plan).unwrap(),
        EngineMode::LeanHttp1
    );

    // Auto selects Hyper for HTTP/2
    cfg.protocol.http2 = true;
    assert_eq!(resolve_engine_mode(&cfg, &plan).unwrap(), EngineMode::Hyper);

    // Lean + HTTP/2 is rejected
    cfg.engine_mode = EngineMode::LeanHttp1;
    assert!(resolve_engine_mode(&cfg, &plan).is_err());

    // HTTP/3 is always compiled in; io_uring is always compiled in on Linux.
    cfg.engine_mode = EngineMode::Http3;
    assert_eq!(resolve_engine_mode(&cfg, &plan).unwrap(), EngineMode::Http3);

    cfg.engine_mode = EngineMode::Auto;
    cfg.protocol.http2 = false;
    cfg.worker_model = WorkerModel::IoUring;
    #[cfg(target_os = "linux")]
    assert_eq!(
        resolve_engine_mode(&cfg, &plan).unwrap(),
        EngineMode::LeanHttp1
    );
    #[cfg(not(target_os = "linux"))]
    assert!(resolve_engine_mode(&cfg, &plan).is_err());

    // Pre-socket guardrail blocks unallowlisted host with exit code 2
    let blocked_cfg = RunConfig {
        guardrails: Guardrails {
            allow_hosts: vec!["localhost".into(), "127.0.0.1".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let engine = CelerEngine::new();
    let err = engine
        .run(
            &blocked_cfg,
            &plan,
            &NoopMetricsSink,
            &LiveControl::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();

    assert!(matches!(err, CelerError::GuardrailViolation(_)));
    assert_eq!(err.exit_code(), EXIT_USAGE_OR_GUARDRAIL);
}

#[tokio::test]
async fn follow_redirects_follows_multi_hop_chain_to_200() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();

    let srv = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = srv_cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        while let Ok(n) = sock.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                            let resp: &[u8] = if req.starts_with("GET /hop1 ") {
                                b"HTTP/1.1 302 Found\r\nLocation: /hop2\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                            } else if req.starts_with("GET /hop2 ") {
                                b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                            } else {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                            };
                            if sock.write_all(resp).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    let url = Url::parse(&format!("http://{addr}/hop1")).unwrap();
    let plan =
        ScenarioPlan::single_request(http::Method::GET, url, vec![], Bytes::new(), true).unwrap();
    let mut cfg = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 2,
            think_time: None,
        },
        max_requests: Some(10),
        duration: None,
        ..Default::default()
    };
    cfg.protocol.follow_redirects = 5;

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &cfg,
            &plan,
            &NoopMetricsSink,
            &LiveControl::new(0.0, 2),
            CancellationToken::new(),
        )
        .await
        .expect("redirect run should succeed");

    cancel.cancel();
    let _ = srv.await;

    assert_eq!(report.throughput.total_completed, 10);
    assert_eq!(report.status_codes.get(&200).copied().unwrap_or(0), 10);
    assert_eq!(report.status_codes.get(&302).copied().unwrap_or(0), 0);
}

#[tokio::test]
async fn lean_http1_decompress_gzip_content_length_and_corrupt_error() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let payload = br#"{"message":"hello compressed world","items":[1,2,3,4,5,6,7,8,9,10]}"#;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload).unwrap();
    let gz_bytes = enc.finish().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gz_clone = gz_bytes.clone();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        for _ in 0..8 {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
            assert!(
                req.to_ascii_lowercase().contains("accept-encoding: gzip"),
                "expected Accept-Encoding: gzip header, got: {req}"
            );
            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                gz_clone.len()
            );
            sock.write_all(resp_head.as_bytes()).await.unwrap();
            sock.write_all(&gz_clone).await.unwrap();
        }
    });

    let url = Url::parse(&format!("http://{addr}/gzip")).unwrap();
    let plan =
        ScenarioPlan::single_request(http::Method::GET, url, vec![], Bytes::new(), true).unwrap();
    let mut cfg = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 1,
            think_time: None,
        },
        duration: None,
        max_requests: Some(8),
        threads: Some(1),
        engine_mode: EngineMode::LeanHttp1,
        ..Default::default()
    };
    cfg.protocol.decompress = true;

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &cfg,
            &plan,
            &NoopMetricsSink,
            &LiveControl::new(0.0, 1),
            CancellationToken::new(),
        )
        .await
        .expect("gzip decompress run succeeded");
    srv.await.unwrap();

    assert_eq!(report.throughput.total_completed, 8);
    assert_eq!(report.throughput.total_failed, 0);
    assert_eq!(report.status_codes.get(&200).copied(), Some(8));
}

#[tokio::test]
async fn scenario_exec_runs_past_drain_timeout_without_premature_exit_or_panic() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();
    let yaml = format!(
        "name: drain-duration-regression\nbase_url: http://{addr}\nsteps:\n  - name: step1\n    method: GET\n    path: /?size=16\n  - name: step2\n    method: GET\n    path: /?size=32\n"
    );
    let wf = celer_scenarios::parse_yaml_workflow(&yaml, None, true).unwrap();

    let cfg = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 2,
            think_time: None,
        },
        threads: Some(1),
        duration: Some(Duration::from_millis(160)),
        drain_timeout: Duration::from_millis(30), // strictly shorter than duration
        max_requests: None,
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let t0 = Instant::now();
    let report = engine
        .run(
            &cfg,
            &wf.plan,
            &NoopMetricsSink,
            &LiveControl::new(0.0, 2),
            CancellationToken::new(),
        )
        .await
        .expect("scenario run longer than drain_timeout must succeed");
    let elapsed = t0.elapsed();

    cancel.cancel();
    let _ = srv.await;

    assert!(
        elapsed >= Duration::from_millis(130),
        "scenario exited prematurely at {elapsed:?} (expected ~160ms)"
    );
    assert!(report.throughput.total_completed > 0);
}

#[tokio::test]
async fn scenario_exec_preserves_yaml_dynamic_url_template() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();

    let srv = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = srv_cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = sock.read(&mut buf).await {
                            if n == 0 { break; }
                            let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                            let resp: &[u8] = if req.starts_with("GET /seed ") {
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\n{\"id\":\"42\"}"
                            } else if req.starts_with("GET /items/42 ") {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                            } else {
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\nbad"
                            };
                            if sock.write_all(resp).await.is_err() { break; }
                        }
                    });
                }
            }
        }
    });

    // Relative path without leading slash + dynamic `{{item_id}}` placeholder.
    let yaml = format!(
        "name: dyn-url-test\nbase_url: http://{addr}\nsteps:\n  - name: seed\n    method: GET\n    path: seed\n    capture:\n      item_id: jsonpath:$.id\n  - name: fetch\n    method: GET\n    path: items/{{{{item_id}}}}\n    assert:\n      - status == 200\n"
    );
    let wf = celer_scenarios::parse_yaml_workflow(&yaml, None, true).unwrap();

    let cfg = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 1,
            think_time: None,
        },
        threads: Some(1),
        duration: None,
        max_requests: Some(4),
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let report = engine
        .run(
            &cfg,
            &wf.plan,
            &NoopMetricsSink,
            &LiveControl::new(0.0, 1),
            CancellationToken::new(),
        )
        .await
        .expect("dynamic URL template scenario should succeed");

    cancel.cancel();
    let _ = srv.await;

    assert_eq!(report.throughput.total_completed, 8);
    assert_eq!(report.status_codes.get(&200).copied().unwrap_or(0), 8);
    assert_eq!(report.status_codes.get(&404).copied().unwrap_or(0), 0);
}

#[tokio::test]
async fn lua_exec_n_quota_completes_without_waiting_for_duration() {
    let cancel = CancellationToken::new();
    let (addr, srv) = start_test_server(cancel.clone()).await.unwrap();
    let url = Url::parse(&format!("http://{addr}/")).unwrap();
    let mut plan =
        ScenarioPlan::single_request(http::Method::GET, url, vec![], Bytes::new(), true).unwrap();
    plan.lua_script = Some(
        r#"
function request()
    return { method = "GET", path = "/?size=8" }
end
"#
        .to_string(),
    );

    let cfg = RunConfig {
        load_model: LoadModel::ClosedLoop {
            concurrency: 2,
            think_time: None,
        },
        threads: Some(1),
        max_requests: Some(6),
        duration: Some(Duration::from_secs(30)), // Must exit immediately on quota, not wait 30s.
        ..Default::default()
    };

    let engine = CelerEngine::new();
    let t0 = Instant::now();
    let report = engine
        .run(
            &cfg,
            &plan,
            &NoopMetricsSink,
            &LiveControl::new(0.0, 2),
            CancellationToken::new(),
        )
        .await
        .expect("lua -n quota run should succeed");
    let elapsed = t0.elapsed();

    cancel.cancel();
    let _ = srv.await;

    assert_eq!(report.throughput.total_completed, 6);
    assert!(
        elapsed < Duration::from_secs(3),
        "lua -n run blocked on duration timer: elapsed={elapsed:?}"
    );
}
