use bytes::Bytes;
use celer_core::traits::{PaddedAtomicBool, PaddedAtomicU64, PaddedAtomicUsize};
use celer_core::{
    ArrivalDistribution, CelerError, CelerTomlConfig, EXIT_GATE_FAILED, EXIT_INTERRUPTED, EXIT_OK,
    EXIT_RUNTIME_ERROR, EXIT_USAGE_OR_GUARDRAIL, Guardrails, LiveControl, LoadModel, LoadStage,
    RunConfig, ScenarioPlan, StageInterpolation, StageUnit, ThresholdMetric, ThresholdOp,
    ThresholdRule, build_http1_wire_request, parse_connect_to, parse_stages, pattern_matches_host,
    redact_header_value, redact_url,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use url::Url;

#[test]
fn parse_stages_valid_and_invalid() {
    let stages = parse_stages("30s:100, 1m:500, 15s:0").unwrap();
    assert_eq!(stages.len(), 3);
    assert_eq!(stages[0].duration, Duration::from_secs(30));
    assert!((stages[0].target - 100.0).abs() < f64::EPSILON);
    assert_eq!(stages[1].duration, Duration::from_secs(60));
    assert!((stages[1].target - 500.0).abs() < f64::EPSILON);
    assert_eq!(stages[2].duration, Duration::from_secs(15));
    assert!((stages[2].target - 0.0).abs() < f64::EPSILON);

    assert!(parse_stages("").is_err());
    assert!(parse_stages("30s").is_err());
    assert!(parse_stages("bad:100").is_err());
    assert!(parse_stages("10s:-5").is_err());
    assert!(parse_stages("10s:NaN").is_err());
}

#[test]
fn parse_connect_to_valid_and_invalid() {
    let ov = parse_connect_to("api.example.com:443:127.0.0.1:8443").unwrap();
    assert_eq!(ov.source_host, "api.example.com");
    assert_eq!(ov.source_port, 443);
    assert_eq!(ov.target_host, "127.0.0.1");
    assert_eq!(ov.target_port, 8443);

    assert!(parse_connect_to("api.example.com:443:127.0.0.1").is_err());
    assert!(parse_connect_to("api.example.com:abc:127.0.0.1:8443").is_err());
    assert!(parse_connect_to("api.example.com:443:127.0.0.1:99999").is_err());
}

#[test]
fn toml_config_parses_profiles_guardrails_and_thresholds() {
    let raw = r#"
[guardrails]
allow_hosts = ["localhost", "127.0.0.0/8", "*.staging.internal"]
max_rate = 10000
max_concurrency = 500
max_requests = 100000
max_duration = "5m"

[defaults]
warmup = "2s"
timeout = "5s"
drain_timeout = "1s"
http2 = true
co_correction = true

[thresholds]
fail_if = ["p99 > 200ms", "error_rate > 1%"]

[profiles.smoke]
concurrency = 5
duration = "10s"
warmup = "1s"
engine = "lean"
"#;

    let cfg = CelerTomlConfig::from_toml_str(raw).unwrap();
    assert_eq!(cfg.guardrails.allow_hosts.len(), 3);
    assert_eq!(cfg.guardrails.max_rate, Some(10_000.0));
    assert_eq!(cfg.guardrails.max_concurrency, Some(500));
    assert_eq!(cfg.guardrails.max_requests, Some(100_000));
    assert_eq!(cfg.defaults.http2, Some(true));
    assert_eq!(cfg.thresholds.fail_if.len(), 2);
    let smoke = cfg.profiles.get("smoke").unwrap();
    assert_eq!(smoke.concurrency, Some(5));
    assert_eq!(smoke.engine.as_deref(), Some("lean"));

    assert!(CelerTomlConfig::from_toml_str("[guardrails\nbroken =").is_err());
}

#[test]
fn http1_wire_request_formatting_and_header_deduplication() {
    let url = Url::parse("http://api.example.com:8080/v1/items?limit=10").unwrap();
    let body = b"{\"name\":\"widget\"}";
    let headers = vec![
        ("Content-Type".into(), "application/json".into()),
        ("X-Custom".into(), "abc".into()),
    ];

    let wire = build_http1_wire_request(&http::Method::POST, &url, &headers, body, true).unwrap();
    let text = std::str::from_utf8(&wire).unwrap();
    assert!(text.starts_with("POST /v1/items?limit=10 HTTP/1.1\r\n"));
    assert!(text.contains("Host: api.example.com:8080\r\n"));
    assert!(text.contains("Connection: keep-alive\r\n"));
    assert!(text.contains(&format!("Content-Length: {}\r\n", body.len())));
    assert!(text.contains("Content-Type: application/json\r\n"));
    assert!(text.contains("X-Custom: abc\r\n"));
    assert!(text.ends_with("\r\n\r\n{\"name\":\"widget\"}"));

    // Explicit Host, Connection, and User-Agent must not be duplicated.
    let custom_headers = vec![
        ("Host".into(), "override.local".into()),
        ("Connection".into(), "close".into()),
        ("User-Agent".into(), "custom-agent/1".into()),
    ];
    let wire2 =
        build_http1_wire_request(&http::Method::GET, &url, &custom_headers, &[], false).unwrap();
    let text2 = std::str::from_utf8(&wire2).unwrap();
    assert_eq!(text2.matches("Host:").count(), 1);
    assert_eq!(text2.matches("Connection:").count(), 1);
    assert_eq!(text2.matches("User-Agent:").count(), 1);
    assert!(text2.contains("Host: override.local\r\n"));
    assert!(text2.contains("Connection: close\r\n"));
}

#[test]
fn scenario_plan_static_fast_path_eligibility() {
    let url = Url::parse("http://127.0.0.1:8080/health").unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();
    assert!(plan.is_static_fast_path_eligible());
    assert_eq!(plan.target_urls().len(), 1);
}

#[test]
fn guardrails_host_glob_cidr_and_dns_rebinding() {
    assert!(pattern_matches_host("localhost", "LOCALHOST"));
    assert!(pattern_matches_host(
        "*.staging.internal",
        "api.staging.internal"
    ));
    assert!(pattern_matches_host(
        "*.staging.internal",
        "a.b.staging.internal"
    ));
    assert!(!pattern_matches_host(
        "*.staging.internal",
        "staging.internal"
    ));
    assert!(!pattern_matches_host(
        "*.staging.internal",
        "evil-staging.internal"
    ));

    assert!(pattern_matches_host("10.0.0.0/8", "10.24.0.1"));
    assert!(!pattern_matches_host("10.0.0.0/8", "192.168.1.1"));
    assert!(pattern_matches_host("::1/128", "::1"));
    assert!(!pattern_matches_host("::1/128", "::2"));
    assert!(pattern_matches_host("fc00::/7", "fd12:3456::1"));

    let g = Guardrails {
        allow_hosts: vec!["localhost".into(), "10.0.0.0/8".into()],
        ..Default::default()
    };
    assert!(
        g.validate_resolved_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .is_ok()
    );
    assert!(
        g.validate_resolved_ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
            .is_ok()
    );
    assert!(
        g.validate_resolved_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
            .is_ok()
    );
    assert!(
        g.validate_resolved_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
            .is_err()
    );
}

#[test]
fn guardrails_tighten_never_widens() {
    let mut cli_g = Guardrails {
        allow_hosts: vec!["localhost".into(), "evil.example.com".into()],
        deny_all: false,
        max_rate: Some(50_000.0),
        max_concurrency: Some(1_000),
        max_requests: Some(500_000),
        max_duration: Some(Duration::from_secs(600)),
    };
    let toml_g = Guardrails {
        allow_hosts: vec!["localhost".into()],
        deny_all: false,
        max_rate: Some(10_000.0),
        max_concurrency: Some(200),
        max_requests: Some(50_000),
        max_duration: Some(Duration::from_secs(60)),
    };

    cli_g.tighten_with(&toml_g);
    assert_eq!(cli_g.allow_hosts, vec!["localhost".to_string()]);
    assert_eq!(cli_g.max_rate, Some(10_000.0));
    assert_eq!(cli_g.max_concurrency, Some(200));
    assert_eq!(cli_g.max_requests, Some(50_000));
    assert_eq!(cli_g.max_duration, Some(Duration::from_secs(60)));
}

#[test]
fn guardrails_pre_flight_checks_all_load_models() {
    let url = Url::parse("http://localhost:8080/").unwrap();
    let urls = vec![&url];

    // Soak mode forbidden when max_duration is set
    let mut cfg = RunConfig {
        duration: None,
        guardrails: Guardrails {
            allow_hosts: vec!["localhost".into()],
            max_duration: Some(Duration::from_secs(30)),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(cfg.guardrails.validate_pre_flight(&cfg, &urls).is_err());

    // Open-loop estimated rate * duration exceeds max_requests
    cfg.duration = Some(Duration::from_secs(10));
    cfg.guardrails.max_requests = Some(500);
    cfg.load_model = LoadModel::OpenLoop {
        rate_rps: 100.0,
        distribution: ArrivalDistribution::Uniform,
        max_in_flight: 50,
    };
    assert!(cfg.guardrails.validate_pre_flight(&cfg, &urls).is_err());

    // Staged target exceeding max_rate
    cfg.guardrails.max_requests = None;
    cfg.guardrails.max_rate = Some(200.0);
    cfg.load_model = LoadModel::Staged {
        stages: vec![LoadStage {
            duration: Duration::from_secs(10),
            target: 500.0,
            interpolation: StageInterpolation::Linear,
        }],
        mode: StageUnit::Rps,
    };
    assert!(cfg.guardrails.validate_pre_flight(&cfg, &urls).is_err());

    // Valid configuration passes
    cfg.load_model = LoadModel::OpenLoop {
        rate_rps: 100.0,
        distribution: ArrivalDistribution::Poisson,
        max_in_flight: 50,
    };
    assert!(cfg.guardrails.validate_pre_flight(&cfg, &urls).is_ok());
}

#[test]
fn secret_redaction_covers_all_sensitive_headers_and_query_params() {
    for hdr in [
        "Authorization",
        "proxy-authorization",
        "Cookie",
        "Set-Cookie",
        "X-API-Key",
        "X-Auth-Token",
    ] {
        assert_eq!(redact_header_value(hdr, "topsecret", true), "[REDACTED]");
        assert_eq!(redact_header_value(hdr, "topsecret", false), "topsecret");
    }
    assert_eq!(
        redact_header_value("Accept", "application/json", true),
        "application/json"
    );

    let url = Url::parse(
        "https://api.example.com/v1?token=t1&api_key=k2&secret=s3&password=p4&sig=g5&safe=ok",
    )
    .unwrap();
    let redacted = redact_url(&url, true);
    for leaked in ["t1", "k2", "s3", "p4", "g5"] {
        assert!(
            !redacted.contains(leaked),
            "secret '{leaked}' leaked in {redacted}"
        );
    }
    assert!(redacted.contains("safe=ok"));
    assert_eq!(redact_url(&url, false), url.as_str());
}

#[test]
fn threshold_rule_parsing_all_operators_and_units() {
    let r_gt = ThresholdRule::parse("p99 > 250ms").unwrap();
    assert_eq!(r_gt.metric, ThresholdMetric::P99);
    assert_eq!(r_gt.op, ThresholdOp::Gt);
    assert!((r_gt.value - 250.0).abs() < 1e-6);
    assert!(r_gt.is_triggered(250.1));
    assert!(!r_gt.is_triggered(250.0));

    let r_sec = ThresholdRule::parse("co.p99 >= 1.5s").unwrap();
    assert_eq!(r_sec.metric, ThresholdMetric::CoP99);
    assert!((r_sec.value - 1500.0).abs() < 1e-6);
    assert!(r_sec.is_triggered(1500.0));

    let r_pct = ThresholdRule::parse("error_rate > 0.5%").unwrap();
    assert!((r_pct.value - 0.005).abs() < 1e-9);
    assert!(r_pct.is_triggered(0.01));

    let r_rps = ThresholdRule::parse("rps < 1000").unwrap();
    assert!(r_rps.is_triggered(999.0));
    assert!(!r_rps.is_triggered(1000.0));

    let r_eq = ThresholdRule::parse("status_5xx != 0").unwrap();
    assert!(r_eq.is_triggered(1.0));
    assert!(!r_eq.is_triggered(0.0));

    assert!(ThresholdRule::parse("unknown_metric > 10").is_err());
    assert!(ThresholdRule::parse("p99 ~= 10ms").is_err());
    assert!(ThresholdRule::parse("p99 >").is_err());
}

#[test]
fn error_exit_codes_and_live_control_alignment() {
    assert_eq!(EXIT_OK, 0);
    assert_eq!(
        CelerError::RuntimeFailure("boom".into()).exit_code(),
        EXIT_RUNTIME_ERROR
    );
    assert_eq!(CelerError::ZeroResponses.exit_code(), EXIT_RUNTIME_ERROR);
    assert_eq!(
        CelerError::InvalidConfig("bad".into()).exit_code(),
        EXIT_USAGE_OR_GUARDRAIL
    );
    assert_eq!(
        CelerError::ParseError("bad".into()).exit_code(),
        EXIT_USAGE_OR_GUARDRAIL
    );
    assert_eq!(
        CelerError::GuardrailViolation("no".into()).exit_code(),
        EXIT_USAGE_OR_GUARDRAIL
    );
    assert_eq!(CelerError::Interrupted.exit_code(), EXIT_INTERRUPTED);
    assert_eq!(
        CelerError::ThresholdFailed("p99".into()).exit_code(),
        EXIT_GATE_FAILED
    );
    assert_eq!(
        CelerError::RegressionDetected("reg".into()).exit_code(),
        EXIT_GATE_FAILED
    );

    assert!(align_of::<PaddedAtomicU64>() >= 64);
    assert!(align_of::<PaddedAtomicUsize>() >= 64);
    assert!(align_of::<PaddedAtomicBool>() >= 64);

    let ctrl = LiveControl::new(100.5, 32);
    assert!((ctrl.target_rps() - 100.5).abs() < 0.02);
    assert_eq!(ctrl.target_vus(), 32);
    assert!(!ctrl.is_paused());
    ctrl.set_target_rps(250.25);
    ctrl.set_target_vus(64);
    ctrl.set_paused(true);
    assert!((ctrl.target_rps() - 250.25).abs() < 0.02);
    assert_eq!(ctrl.target_vus(), 64);
    assert!(ctrl.is_paused());
}

#[test]
fn celer_paths_defaults_to_dot_celer_under_home_and_supports_override() {
    use std::path::PathBuf;

    let from_home = celer_core::CelerPaths::resolve_from_env(
        None,
        Some(PathBuf::from("/home/alice")),
        PathBuf::from("/tmp"),
    );
    assert_eq!(
        from_home.root(),
        PathBuf::from("/home/alice/.celer").as_path()
    );
    assert_eq!(
        from_home.config_path(),
        PathBuf::from("/home/alice/.celer/celer.toml")
    );
    assert_eq!(
        from_home.history_dir(),
        PathBuf::from("/home/alice/.celer/history")
    );
    assert_eq!(
        from_home.snapshots_dir(),
        PathBuf::from("/home/alice/.celer/snapshots")
    );
    assert_eq!(
        from_home.reports_dir(),
        PathBuf::from("/home/alice/.celer/reports")
    );
    assert_eq!(
        from_home.cache_dir(),
        PathBuf::from("/home/alice/.celer/cache")
    );
    assert_eq!(
        from_home.logs_dir(),
        PathBuf::from("/home/alice/.celer/logs")
    );

    let from_override = celer_core::CelerPaths::resolve_from_env(
        Some(PathBuf::from("/srv/celer-state")),
        Some(PathBuf::from("/home/alice")),
        PathBuf::from("/tmp"),
    );
    assert_eq!(
        from_override.root(),
        PathBuf::from("/srv/celer-state").as_path()
    );
    assert_eq!(
        from_override.history_dir(),
        PathBuf::from("/srv/celer-state/history")
    );
}

#[test]
fn guardrails_tighten_disjoint_sets_deny_all_and_asymmetric_wildcard() {
    let mut g1 = Guardrails {
        allow_hosts: vec!["*.staging.internal".into()],
        ..Default::default()
    };
    let g2 = Guardrails {
        allow_hosts: vec!["api.staging.internal".into()],
        ..Default::default()
    };
    g1.tighten_with(&g2);
    assert!(!g1.deny_all);
    assert!(
        g1.validate_url(&Url::parse("https://api.staging.internal/").unwrap())
            .is_ok()
    );
    assert!(
        g1.validate_url(&Url::parse("https://other.staging.internal/").unwrap())
            .is_err()
    );

    let mut d1 = Guardrails {
        allow_hosts: vec!["a.internal".into()],
        ..Default::default()
    };
    let d2 = Guardrails {
        allow_hosts: vec!["b.internal".into()],
        ..Default::default()
    };
    d1.tighten_with(&d2);
    assert!(d1.deny_all);
    assert!(
        d1.validate_url(&Url::parse("https://a.internal/").unwrap())
            .is_err()
    );
    assert!(
        d1.validate_resolved_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .is_err()
    );
}

#[test]
fn redact_url_masks_authority_credentials_and_parse_connect_to_ipv6() {
    let url = Url::parse("https://admin:s3cr3t@staging.internal/api").unwrap();
    let redacted = redact_url(&url, true);
    assert!(!redacted.contains("s3cr3t"));
    assert!(!redacted.contains("admin:"));

    let ov = parse_connect_to("[::1]:8080:[::1]:9090").unwrap();
    assert_eq!(ov.source_host, "::1");
    assert_eq!(ov.source_port, 8080);
    assert_eq!(ov.target_host, "::1");
    assert_eq!(ov.target_port, 9090);

    let wire = build_http1_wire_request(
        &http::Method::POST,
        &Url::parse("http://localhost:8080/empty").unwrap(),
        &[],
        b"",
        true,
    )
    .unwrap();
    let wire_s = std::str::from_utf8(&wire).unwrap();
    assert!(wire_s.contains("Content-Length: 0\r\n"));

    assert!(ThresholdRule::parse("p99 > 1h").is_ok());
    assert!(ThresholdRule::parse("p99 > NaN").is_err());
}

#[test]
fn parse_connect_to_rejects_trailing_colon() {
    let ok = parse_connect_to("127.0.0.1:8080:127.0.0.1:9090").unwrap();
    assert_eq!(ok.source_host, "127.0.0.1");
    assert_eq!(ok.source_port, 8080);
    assert_eq!(ok.target_host, "127.0.0.1");
    assert_eq!(ok.target_port, 9090);

    assert!(parse_connect_to("127.0.0.1:8080:127.0.0.1:9090:").is_err());
    assert!(parse_connect_to("[::1]:8080:[::1]:9090:").is_err());
}
