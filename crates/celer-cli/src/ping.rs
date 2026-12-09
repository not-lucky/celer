use crate::cli::PingArgs;
use bytes::Bytes;
use celer_core::{
    CelerError, DnsCacheMode, DnsConfig, ProtocolConfig, RequestSample, RunConfig, ScenarioPlan,
    TlsConfig,
};
use celer_engine::run_single_ping_probe;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

/// Runs `celer ping`: 1 RPS phase-timing diagnostic waterfall and bottleneck verdict.
pub async fn run_ping(args: &PingArgs, cancel: CancellationToken) -> Result<i32, CelerError> {
    let url = Url::parse(&args.target)
        .map_err(|e| CelerError::ParseError(format!("invalid ping URL '{}': {e}", args.target)))?;
    let method =
        http::Method::from_bytes(args.method.to_ascii_uppercase().as_bytes()).map_err(|e| {
            CelerError::ParseError(format!("invalid HTTP method '{}': {e}", args.method))
        })?;

    let mut headers = Vec::new();
    for raw in &args.headers {
        let (k, v) = raw.split_once(':').ok_or_else(|| {
            CelerError::ParseError(format!("invalid header '{raw}'; expected 'Name: Value'"))
        })?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }

    let timeout = humantime::parse_duration(&args.timeout).map_err(|e| {
        CelerError::ParseError(format!("invalid --timeout '{}': {e}", args.timeout))
    })?;

    let config = RunConfig {
        timeout,
        protocol: ProtocolConfig {
            http2: args.http2,
            keep_alive: false,
            ..Default::default()
        },
        tls: TlsConfig {
            insecure: args.insecure,
            session_resumption: false,
            ..Default::default()
        },
        dns: DnsConfig {
            cache_mode: DnsCacheMode::Off,
            ..Default::default()
        },
        ..Default::default()
    };

    let plan = ScenarioPlan::single_request(method, url.clone(), headers, Bytes::new(), false)?;
    let mut samples: Vec<RequestSample> = Vec::with_capacity(args.count as usize);

    let safe_target = celer_core::redact_url(&url, true);
    if !args.json {
        println!(
            "PING {} ({} probes @ 1 RPS, fresh connections)\n",
            safe_target, args.count
        );
        println!(
            "{:>4}  {:>6}  {:>8}  {:>8}  {:>8}  {:>8}  {:>8}  {:>9}",
            "SEQ", "STATUS", "DNS", "TCP", "TLS", "TTFB", "BODY", "TOTAL"
        );
    }

    for seq in 1..=args.count {
        if cancel.is_cancelled() {
            return Err(CelerError::Interrupted);
        }
        let sample = run_single_ping_probe(&config, &plan, seq).await?;
        if !args.json {
            let status_str = match (sample.status_code, sample.error) {
                (Some(c), _) => c.to_string(),
                (None, Some(e)) => format!("{e}"),
                _ => "ERR".to_string(),
            };
            let p = &sample.phases;
            println!(
                "{:>4}  {:>6}  {:>6.2}ms  {:>6.2}ms  {:>6.2}ms  {:>6.2}ms  {:>6.2}ms  {:>7.2}ms",
                seq,
                status_str,
                ns_to_ms(p.dns_ns),
                ns_to_ms(p.tcp_connect_ns),
                ns_to_ms(p.tls_handshake_ns),
                ns_to_ms(p.ttfb_ns),
                ns_to_ms(p.body_read_ns),
                ns_to_ms(sample.completed_at_ns),
            );
        }
        samples.push(sample);

        if seq < args.count {
            tokio::select! {
                _ = cancel.cancelled() => return Err(CelerError::Interrupted),
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    let ok_samples: Vec<&RequestSample> = samples.iter().filter(|s| s.error.is_none()).collect();
    if args.json {
        let out = serde_json::to_string_pretty(&samples)
            .map_err(|e| CelerError::RuntimeFailure(e.to_string()))?;
        println!("{out}");
    } else if !ok_samples.is_empty() {
        let n = ok_samples.len() as f64;
        let mean_total = ok_samples
            .iter()
            .map(|s| ns_to_ms(s.completed_at_ns))
            .sum::<f64>()
            / n;
        let mean_ttfb = ok_samples
            .iter()
            .map(|s| ns_to_ms(s.phases.ttfb_ns))
            .sum::<f64>()
            / n;
        let mean_handshake = ok_samples
            .iter()
            .map(|s| ns_to_ms(s.phases.tcp_connect_ns + s.phases.tls_handshake_ns))
            .sum::<f64>()
            / n;
        println!();
        println!(
            "Summary: {}/{} probes succeeded | mean total: {:.2}ms (handshake: {:.2}ms, TTFB: {:.2}ms)",
            ok_samples.len(),
            samples.len(),
            mean_total,
            mean_handshake,
            mean_ttfb
        );
    }

    if ok_samples.is_empty() {
        Ok(celer_core::EXIT_RUNTIME_ERROR)
    } else {
        Ok(celer_core::EXIT_OK)
    }
}

fn ns_to_ms(ns: u64) -> f64 {
    ns as f64 / 1_000_000.0
}
