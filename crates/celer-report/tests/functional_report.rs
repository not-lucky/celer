use celer_core::{
    ClientTelemetry, EngineMode, LiveSnapshot, LoadModel, MetricsSink, PhaseTimings,
    REPORT_SCHEMA_VERSION, Reporter, RequestSample, RunBookmark, RunMetadata, RunReport,
    SampledRequestRecord, ThresholdRule, TransportErrorKind, WorkerModel,
};
use celer_metrics::{MetricsAggregator, WorkerMetrics};
use celer_report::{
    CsvReporter, HistoryStore, HtmlReporter, JsonReporter, JunitReporter, MarkdownReporter,
    PrometheusExporter, STREAM_MAGIC, SampleStreamWriter, StreamEncoding, StreamHeader,
    TextReporter, aggregate_samples_to_report, format_curl_command, generate_json_schema,
    read_sample_stream,
};
use chrono::Utc;
use std::net::SocketAddr;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

fn sample_report(target: &str, with_failed_threshold: bool) -> RunReport {
    let mut w = WorkerMetrics::new(0, true, 5);
    let phases = PhaseTimings {
        dns_ns: 200_000,
        tcp_connect_ns: 500_000,
        tls_handshake_ns: 0,
        req_write_ns: 100_000,
        ttfb_ns: 4_000_000,
        body_read_ns: 200_000,
        connection_reused: true,
    };
    for i in 0..100 {
        w.record_success(
            200,
            5_000_000 + (i % 5) * 100_000,
            Some(5_000_000 + (i % 5) * 100_000),
            Some(10_000_000),
            &phases,
            64,
            256,
            (i / 50) as usize,
            true,
        );
    }
    let meta = RunMetadata {
        celer_version: "0.1.0".into(),
        started_at: Utc::now(),
        finished_at: Utc::now(),
        target: target.into(),
        method: "GET".into(),
        protocol: "HTTP/1.1".into(),
        engine_used: EngineMode::LeanHttp1,
        worker_model: WorkerModel::ThreadPerCore,
        workers: 1,
        load_model: LoadModel::OpenLoop {
            rate_rps: 50.0,
            distribution: celer_core::ArrivalDistribution::Uniform,
            max_in_flight: 100,
        },
        interrupted: false,
    };
    let thresholds = if with_failed_threshold {
        vec![
            ThresholdRule::parse("p99 > 1ms").unwrap(),
            ThresholdRule::parse("error_rate > 5%").unwrap(),
        ]
    } else {
        vec![ThresholdRule::parse("p99 > 500ms").unwrap()]
    };
    let bookmarks = vec![RunBookmark {
        elapsed_secs: 1.0,
        label: "scaled pods to 6".into(),
        timestamp: Utc::now(),
    }];
    let mut report = MetricsAggregator::aggregate(
        &[w],
        meta,
        2.0,
        ClientTelemetry::default(),
        bookmarks,
        &thresholds,
        false,
        Vec::new(),
    );
    report.sampled_requests.push(SampledRequestRecord {
        request_id: 7,
        method: "POST".into(),
        url: "http://127.0.0.1:8080/orders?token=secret_tok_123&page=1".into(),
        headers: vec![
            ("Authorization".into(), "Bearer super_secret_jwt".into()),
            ("Content-Type".into(), "application/json".into()),
        ],
        status_code: Some(500),
        latency_ms: 42.5,
        error: None,
        phases,
        body_preview: Some(r#"{"id":1}"#.into()),
    });
    report
}

#[test]
fn json_report_and_draft_2020_12_schema() {
    let report = sample_report("http://127.0.0.1:8080/api", false);
    let mut buf = Vec::new();
    JsonReporter::pretty()
        .write_report(&report, &mut buf)
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(parsed["schema_version"], REPORT_SCHEMA_VERSION);
    assert_eq!(parsed["throughput"]["total_completed"], 100);

    let schema_str = generate_json_schema().unwrap();
    let schema: serde_json::Value = serde_json::from_str(&schema_str).unwrap();
    assert!(
        schema["$schema"]
            .as_str()
            .is_some_and(|s| s.contains("2020-12")),
        "expected Draft 2020-12 JSON Schema, got {:?}",
        schema["$schema"]
    );
    assert!(schema["properties"]["schema_version"].is_object());
    assert!(schema["properties"]["throughput"].is_object());
    assert!(schema["properties"]["latency"].is_object());
    assert!(schema["properties"]["verdict"].is_object());
}

#[test]
fn csv_markdown_text_and_junit_reporters() {
    let report = sample_report("http://127.0.0.1:8080/api?a=1&b=2", true);

    let mut csv = Vec::new();
    CsvReporter.write_report(&report, &mut csv).unwrap();
    let csv_s = String::from_utf8(csv).unwrap();
    assert!(csv_s.starts_with("section,key,value,unit\n"));
    assert!(csv_s.contains("throughput,total_completed,100,count"));
    assert!(csv_s.contains("rps_series,sec_0,"));

    let mut md = Vec::new();
    MarkdownReporter.write_report(&report, &mut md).unwrap();
    let md_s = String::from_utf8(md).unwrap();
    assert!(md_s.contains("## Celer Benchmark Report"));
    assert!(md_s.contains("scaled pods to 6"));
    assert!(md_s.contains("| `p99 > 1ms`"));

    let mut txt = Vec::new();
    TextReporter.write_report(&report, &mut txt).unwrap();
    let txt_s = String::from_utf8(txt).unwrap();
    assert!(txt_s.contains("Verdict:"));
    assert!(txt_s.contains("scaled pods to 6"));

    let mut xml = Vec::new();
    JunitReporter.write_report(&report, &mut xml).unwrap();
    let xml_s = String::from_utf8(xml).unwrap();
    assert!(xml_s.contains(r#"<testsuite name="celer" tests="2" failures="1""#));
    assert!(xml_s.contains("&amp;b=2")); // XML escaping
    assert!(xml_s.contains("<failure "));
}

#[test]
fn html_report_is_offline_and_redacts_secrets_by_default() {
    let report = sample_report("http://127.0.0.1:8080/orders", false);

    let mut redacted_html = Vec::new();
    HtmlReporter {
        redact_secrets: true,
    }
    .write_report(&report, &mut redacted_html)
    .unwrap();
    let html_s = String::from_utf8(redacted_html).unwrap();

    assert!(html_s.contains("<!DOCTYPE html>"));
    assert!(html_s.contains("<svg "));
    assert!(html_s.contains("Copy as cURL"));
    assert!(html_s.contains("scaled pods to 6"));
    // Zero external CDN calls
    assert!(!html_s.contains("https://cdn"));
    assert!(!html_s.contains("unpkg.com"));
    assert!(!html_s.contains("jsdelivr.net"));
    // Secrets redacted by default
    assert!(!html_s.contains("super_secret_jwt"));
    assert!(!html_s.contains("secret_tok_123"));
    assert!(html_s.contains("[REDACTED]"));

    // Opt-out with redact_secrets = false
    let mut unredacted_html = Vec::new();
    HtmlReporter {
        redact_secrets: false,
    }
    .write_report(&report, &mut unredacted_html)
    .unwrap();
    let unredacted_s = String::from_utf8(unredacted_html).unwrap();
    assert!(unredacted_s.contains("super_secret_jwt"));
}

#[test]
fn curl_export_redacts_sensitive_headers_and_query_params() {
    let headers = vec![
        ("Authorization".into(), "Bearer secret123".into()),
        ("X-API-Key".into(), "key_xyz".into()),
        ("Accept".into(), "application/json".into()),
    ];
    let redacted = format_curl_command(
        "POST",
        "https://api.example.com/v1?token=tok999&page=2",
        &headers,
        Some(r#"{"ok":true}"#),
        true,
    );
    assert!(!redacted.contains("secret123"));
    assert!(!redacted.contains("key_xyz"));
    assert!(!redacted.contains("tok999"));
    assert!(redacted.contains("[REDACTED]"));
    assert!(redacted.contains("page=2"));
    assert!(redacted.contains("application/json"));

    let revealed = format_curl_command(
        "POST",
        "https://api.example.com/v1?token=tok999&page=2",
        &headers,
        None,
        false,
    );
    assert!(revealed.contains("secret123"));
    assert!(revealed.contains("tok999"));
}

#[test]
fn binary_and_ndjson_stream_roundtrip_and_aggregation() {
    let header = StreamHeader {
        celer_version: "0.1.0".into(),
        started_at: Utc::now(),
        target: "http://127.0.0.1:8080/".into(),
        method: "GET".into(),
        protocol: "HTTP/1.1".into(),
        engine_used: EngineMode::LeanHttp1,
        worker_model: WorkerModel::ThreadPerCore,
        workers: 1,
        load_model: LoadModel::OpenLoop {
            rate_rps: 100.0,
            distribution: celer_core::ArrivalDistribution::Uniform,
            max_in_flight: 16,
        },
        co_correction: true,
    };

    let samples: Vec<RequestSample> = (0..25)
        .map(|i| RequestSample {
            request_id: i,
            step_name: None,
            scheduled_at_ns: i * 10_000_000,
            sent_at_ns: i * 10_000_000,
            completed_at_ns: i * 10_000_000 + 3_000_000,
            phases: PhaseTimings {
                ttfb_ns: 2_500_000,
                connection_reused: true,
                ..Default::default()
            },
            status_code: if i == 24 { None } else { Some(200) },
            bytes_sent: 64,
            bytes_received: 128,
            error: if i == 24 {
                Some(TransportErrorKind::Timeout)
            } else {
                None
            },
            assertions_passed: true,
            failed_assertions: Vec::new(),
        })
        .collect();

    for encoding in [StreamEncoding::Bin, StreamEncoding::Ndjson] {
        let mut buf = Vec::new();
        {
            let mut writer = SampleStreamWriter::new(&mut buf, encoding, &header).unwrap();
            for s in &samples {
                writer.write_sample(s).unwrap();
            }
            writer.flush().unwrap();
        }
        if encoding == StreamEncoding::Bin {
            assert!(buf.starts_with(STREAM_MAGIC));
        }
        let decoded = read_sample_stream(buf.as_slice()).unwrap();
        assert_eq!(decoded.samples.len(), 25);
        assert!(decoded.header.is_some());

        let report = aggregate_samples_to_report(&decoded, &[]);
        assert_eq!(report.throughput.total_completed, 25);
        assert_eq!(report.status_codes.get(&200), Some(&24));
        assert_eq!(report.errors.get(&TransportErrorKind::Timeout), Some(&1));
        assert!(report.latency.co_corrected.is_some());
    }
}

#[test]
fn history_store_aliases_tags_and_prune_preserves_tagged_baselines() {
    let dir = TempDir::new().unwrap();
    let store = HistoryStore::with_dir(dir.path(), 3);

    let r1 = sample_report("http://127.0.0.1/r1", false);
    let r2 = sample_report("http://127.0.0.1/r2", false);
    let r3 = sample_report("http://127.0.0.1/r3", false);
    let r4 = sample_report("http://127.0.0.1/r4", false);
    let r5 = sample_report("http://127.0.0.1/r5", false);

    let e1 = store.save_run(&r1, Some("main")).unwrap();
    assert_eq!(e1.id, 1);
    store.save_run(&r2, None).unwrap();
    store.save_run(&r3, None).unwrap();
    store.save_run(&r4, None).unwrap();
    store.save_run(&r5, None).unwrap();

    // Retention is 3 untagged runs, so r2 was auto-pruned, while tagged #1 ("main") was preserved!
    let list = store.list().unwrap();
    assert_eq!(list.len(), 4);
    assert!(
        list.iter()
            .any(|e| e.id == 1 && e.tags.contains(&"main".to_string()))
    );

    let (last, _) = store.load_report("@last").unwrap();
    assert_eq!(last.metadata.target, "http://127.0.0.1/r5");

    let (prev, _) = store.load_report("@prev").unwrap();
    assert_eq!(prev.metadata.target, "http://127.0.0.1/r4");

    let (tagged, _) = store.load_report("@tag:main").unwrap();
    assert_eq!(tagged.metadata.target, "http://127.0.0.1/r1");

    let removed = store.prune(1).unwrap();
    assert_eq!(removed, 2);
    // Tagged baseline still intact after explicit prune!
    assert!(store.load_report("@tag:main").is_ok());
}

#[tokio::test]
async fn prometheus_exporter_serves_live_metrics() {
    let exporter = PrometheusExporter::new();
    exporter.on_snapshot(&LiveSnapshot {
        elapsed_secs: 3.5,
        total_requests: 1234,
        interval_rps: 450.5,
        error_count: 2,
        p50_ms: 1.2,
        p95_ms: 3.4,
        p99_ms: 8.9,
        active_connections: 16,
        generator_saturated: false,
        ..Default::default()
    });

    let cancel = CancellationToken::new();
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (bound, handle) = exporter.spawn_server(addr, cancel.clone()).await.unwrap();

    let mut stream = TcpStream::connect(bound).await.unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();

    assert!(resp.contains("200 OK"));
    assert!(resp.contains("celer_requests_total 1234"));
    assert!(resp.contains("celer_errors_total 2"));
    assert!(resp.contains("celer_rps_current 450.500"));
    assert!(resp.contains(r#"celer_latency_ms{quantile="0.99"} 8.9000"#));
    assert!(resp.contains("celer_generator_saturated 0"));

    cancel.cancel();
    let _ = handle.await;
}

#[test]
fn curl_export_quotes_query_string_ampersands_and_question_marks() {
    let cmd = format_curl_command(
        "GET",
        "https://api.example.com/v1/items?a=1&b=2",
        &[],
        None,
        true,
    );
    assert!(cmd.contains("'https://api.example.com/v1/items?a=1&b=2'"));
}
