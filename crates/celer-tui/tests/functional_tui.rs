use celer_core::{
    Guardrails, LatencyBucket, LiveControl, LiveSnapshot, LoadModel, PhaseTimings, RequestSample,
    TransportErrorKind,
};
use celer_tui::{TuiApp, TuiConfig, TuiTab, ui};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use std::time::Duration;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn make_app(dir: &TempDir, open_loop: bool, monochrome: bool) -> (TuiApp, LiveControl) {
    let (load_model, control) = if open_loop {
        (
            LoadModel::OpenLoop {
                rate_rps: 100.0,
                distribution: celer_core::ArrivalDistribution::Uniform,
                max_in_flight: 100,
            },
            LiveControl::new(100.0, 50),
        )
    } else {
        (
            LoadModel::ClosedLoop {
                concurrency: 20,
                think_time: None,
            },
            LiveControl::new(0.0, 20),
        )
    };

    let cfg = TuiConfig {
        celer_version: "0.1.0".into(),
        method: "POST".into(),
        target_url: "https://api.staging.internal/v1/orders?token=secret_tok".into(),
        headers: vec![
            ("Authorization".into(), "Bearer super_secret_token".into()),
            ("Content-Type".into(), "application/json".into()),
        ],
        protocol: "HTTP/2".into(),
        engine_label: "Hyper".into(),
        duration: Some(Duration::from_secs(30)),
        load_model,
        guardrails: Guardrails {
            max_rate: Some(115.0),
            max_concurrency: Some(25),
            ..Default::default()
        },
        redact_secrets: true,
        monochrome,
        snapshot_dir: dir.path().to_path_buf(),
    };

    (TuiApp::new(cfg, control.clone()), control)
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

#[test]
fn renders_all_four_panels_and_monochrome_without_panics() {
    let dir = TempDir::new().unwrap();
    for mono in [false, true] {
        let (mut app, _) = make_app(&dir, true, mono);
        app.push_snapshot(LiveSnapshot {
            elapsed_secs: 5.0,
            total_requests: 500,
            interval_rps: 100.0,
            error_count: 3,
            p50_ms: 4.0,
            p95_ms: 12.0,
            p99_ms: 25.0,
            co_p50_ms: Some(4.5),
            co_p95_ms: Some(15.0),
            co_p99_ms: Some(40.0),
            active_connections: 12,
            generator_saturated: false,
            status_2xx: 497,
            status_5xx: 3,
            phase_dns_ms: 0.2,
            phase_tcp_ms: 0.8,
            phase_tls_ms: 1.5,
            phase_write_ms: 0.1,
            phase_ttfb_ms: 9.0,
            phase_body_ms: 0.4,
            latency_buckets: vec![
                LatencyBucket {
                    lower_ms: 0.0,
                    upper_ms: 5.0,
                    count: 300,
                },
                LatencyBucket {
                    lower_ms: 5.0,
                    upper_ms: 25.0,
                    count: 200,
                },
            ],
            ..Default::default()
        });
        app.push_sample(&RequestSample {
            request_id: 42,
            step_name: None,
            scheduled_at_ns: 0,
            sent_at_ns: 0,
            completed_at_ns: 85_000_000,
            phases: PhaseTimings {
                ttfb_ns: 80_000_000,
                ..Default::default()
            },
            status_code: Some(503),
            bytes_sent: 100,
            bytes_received: 50,
            error: None,
            assertions_passed: true,
            failed_assertions: Vec::new(),
        });

        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();

        for tab in [
            TuiTab::TimeSeries,
            TuiTab::HeatmapHist,
            TuiTab::StatusPhases,
            TuiTab::Inspector,
        ] {
            app.active_tab = tab;
            terminal.draw(|f| ui::draw(f, &app)).unwrap();
        }
    }
}

#[test]
fn live_scaling_respects_guardrail_ceilings() {
    let dir = TempDir::new().unwrap();
    let cancel = CancellationToken::new();

    // Open-loop RPS scaling with max_rate = 115.0
    let (mut app, control) = make_app(&dir, true, false);
    app.handle_key(key(KeyCode::Char(']')), &cancel);
    assert!((control.target_rps() - 110.0).abs() < 0.1);
    app.handle_key(key(KeyCode::Char(']')), &cancel);
    // Clamped at guardrail max_rate = 115.0 (110 * 1.1 = 121 -> clamped to 115)
    assert!((control.target_rps() - 115.0).abs() < 0.1);
    app.handle_key(key(KeyCode::Char('[')), &cancel);
    assert!(control.target_rps() < 115.0);

    // Closed-loop VU scaling with max_concurrency = 25
    let (mut cl_app, cl_control) = make_app(&dir, false, false);
    cl_app.handle_key(key(KeyCode::Char(']')), &cancel);
    assert_eq!(cl_control.target_vus(), 22);
    cl_app.handle_key(key(KeyCode::Char(']')), &cancel);
    cl_app.handle_key(key(KeyCode::Char(']')), &cancel);
    assert_eq!(cl_control.target_vus(), 25); // clamped at guardrail max_concurrency
}

#[test]
fn bookmarks_snapshot_freeze_and_redacted_curl_export() {
    let dir = TempDir::new().unwrap();
    let cancel = CancellationToken::new();
    let (mut app, control) = make_app(&dir, true, false);

    // 1. Bookmark input flow: press 'm', type "pods=6", press Enter
    app.handle_key(key(KeyCode::Char('m')), &cancel);
    for ch in "pods=6".chars() {
        app.handle_key(key(KeyCode::Char(ch)), &cancel);
    }
    app.handle_key(key(KeyCode::Enter), &cancel);
    assert_eq!(app.bookmarks.len(), 1);
    assert_eq!(app.bookmarks[0].label, "pods=6");
    assert_eq!(control.bookmarks().len(), 1);

    // 2. Save mid-run snapshot ('s')
    app.handle_key(key(KeyCode::Char('s')), &cancel);
    let snap_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("celer-snapshot-")
        })
        .collect();
    assert_eq!(snap_files.len(), 1);

    // 3. Toggle CO/Raw ('c')
    assert!(app.use_co_latency);
    app.handle_key(key(KeyCode::Char('c')), &cancel);
    assert!(!app.use_co_latency);

    // 4. Push failed sample, freeze inspector ('p'), verify new samples ignored while frozen
    app.push_sample(&RequestSample {
        request_id: 99,
        step_name: None,
        scheduled_at_ns: 0,
        sent_at_ns: 0,
        completed_at_ns: 100_000_000,
        phases: PhaseTimings::default(),
        status_code: Some(500),
        bytes_sent: 10,
        bytes_received: 10,
        error: Some(TransportErrorKind::Timeout),
        assertions_passed: false,
        failed_assertions: Vec::new(),
    });
    assert_eq!(app.inspector.len(), 1);
    app.handle_key(key(KeyCode::Char('p')), &cancel);
    assert!(app.inspector_frozen);
    app.push_sample(&RequestSample {
        request_id: 100,
        step_name: None,
        scheduled_at_ns: 0,
        sent_at_ns: 0,
        completed_at_ns: 100_000_000,
        phases: PhaseTimings::default(),
        status_code: Some(502),
        bytes_sent: 10,
        bytes_received: 10,
        error: None,
        assertions_passed: true,
        failed_assertions: Vec::new(),
    });
    assert_eq!(app.inspector.len(), 1);

    // 5. Export redacted curl ('e')
    app.handle_key(key(KeyCode::Char('e')), &cancel);
    let repro_path = dir.path().join("celer-repro-99.sh");
    let repro = std::fs::read_to_string(repro_path).unwrap();
    assert!(repro.contains("curl"));
    assert!(repro.contains("[REDACTED]"));
    assert!(!repro.contains("super_secret_token"));
    assert!(!repro.contains("secret_tok"));

    // 6. Quit ('q') cancels CancellationToken
    assert!(!cancel.is_cancelled());
    let quit = app.handle_key(key(KeyCode::Char('q')), &cancel);
    assert!(quit);
    assert!(cancel.is_cancelled());
}
