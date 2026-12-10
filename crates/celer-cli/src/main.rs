mod cli;
mod doctor;
mod init;
mod ping;

use celer_cluster::{
    CoordinatorConfig, OnWorkerLoss, PartitionStrategy, WorkerConfig, run_coordinator,
    run_worker_once,
};
use celer_core::{
    CelerError, EXIT_INTERRUPTED, EXIT_OK, LiveControl, LiveSnapshot, LoadEngine, LoadModel,
    MetricsSink, RequestSample, RunBookmark, RunReport, ThresholdRule, redact_url,
};
use celer_engine::{
    CelerEngine, RampOptions, resolve_engine_mode, run_capacity_ramp, write_ramp_text_report,
};
use celer_mcp::{McpPolicy, McpServer};
use celer_metrics::{CompareMetricKind, CompareOptions, compare_reports};
use celer_report::{
    CompareFormat, HistoryStore, HtmlReporter, PrometheusExporter, ReportFormat,
    SampleStreamWriter, StreamHeader, aggregate_samples_to_report, generate_json_schema,
    read_sample_stream, write_comparison, write_dry_run_plan, write_formatted_report,
    write_text_report,
};
use celer_scenarios::{OpenApiOverrides, parse_access_log, parse_openapi_spec};
use celer_server::{ServerConfig, WebUiHub};
use celer_tui::{TuiApp, TuiConfig, TuiSink, is_monochrome_env, run_tui_loop, should_enable_tui};
use clap::{CommandFactory, Parser};
use cli::{
    AttackArgs, Cli, CliPartition, CliWorkerLoss, ClusterArgs, ClusterCommand, Commands,
    CompareArgs, HistoryArgs, HistoryCommand, McpArgs, OpenApiArgs, PlotArgs, RampArgs, ReplayArgs,
    ReportArgs, RunArgs, build_run_config_and_plan, parse_threshold_pct,
};
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Fan-out `MetricsSink` forwarding live snapshots/samples to TUI and/or Prometheus.
struct CompositeSink {
    sinks: Vec<Box<dyn MetricsSink>>,
}

impl MetricsSink for CompositeSink {
    fn on_snapshot(&self, snapshot: &LiveSnapshot) {
        for s in &self.sinks {
            s.on_snapshot(snapshot);
        }
    }

    fn on_sample(&self, sample: &RequestSample) {
        for s in &self.sinks {
            s.on_sample(sample);
        }
    }

    fn on_bookmark(&self, bookmark: &RunBookmark) {
        for s in &self.sinks {
            s.on_bookmark(bookmark);
        }
    }
}

fn main() -> ExitCode {
    let parsed = Cli::parse();

    // Fast synchronous commands: zero Tokio runtime startup overhead.
    let sync_result = match &parsed.command {
        Some(Commands::Report(rep_args)) => Some(execute_report(rep_args)),
        Some(Commands::Plot(plot_args)) => Some(execute_plot(plot_args)),
        Some(Commands::Compare(cmp_args)) => Some(execute_compare(cmp_args)),
        Some(Commands::History(hist_args)) => Some(execute_history(hist_args)),
        Some(Commands::Schema) => Some(execute_schema()),
        Some(Commands::Doctor(doc_args)) => Some(doctor::run_doctor(doc_args)),
        Some(Commands::Init(init_args)) => Some(init::run_init(init_args)),
        Some(Commands::Completions(comp_args)) => {
            let mut cmd = Cli::command();
            let name = cmd.get_name().to_string();
            clap_complete::generate(comp_args.shell, &mut cmd, name, &mut std::io::stdout());
            Some(Ok(EXIT_OK))
        }
        _ => None,
    };
    if let Some(result) = sync_result {
        return match result {
            Ok(code) => ExitCode::from(code as u8),
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(err.exit_code() as u8)
            }
        };
    }

    // Only server/cluster/mcp need a multi-threaded Tokio runtime; load runs spawn their own
    // thread-per-core workers and benefit from a lightweight single-threaded control runtime.
    let needs_mt = matches!(
        parsed.command,
        Some(Commands::Server(_) | Commands::Cluster(_) | Commands::Mcp(_))
    );
    let rt = if needs_mt {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }
    .expect("failed to build Tokio runtime");

    let result = rt.block_on(async move {
        let cancel = CancellationToken::new();
        spawn_double_ctrl_c_handler(cancel.clone());

        match parsed.command {
            Some(Commands::Run(run_args)) => execute_run(&run_args, cancel).await,
            Some(Commands::Attack(atk_args)) => execute_attack(&atk_args, cancel).await,
            Some(Commands::Ping(ping_args)) => ping::run_ping(&ping_args, cancel).await,
            Some(Commands::Server(srv_args)) => {
                let cfg = ServerConfig {
                    listen: srv_args.listen,
                    max_response_bytes: srv_args.max_response_bytes,
                    so_reuseport: srv_args.so_reuseport,
                    http2: srv_args.http2 && !srv_args.no_http2,
                    tls_cert: srv_args.tls_cert,
                    tls_key: srv_args.tls_key,
                    http3: srv_args.http3,
                };
                let scheme = if cfg.tls_cert.is_some() { "https" } else { "http" };
                eprintln!(
                    "celer server listening on {scheme}://{} (http2={}, http3={}, max_response_bytes={})",
                    cfg.listen, cfg.http2, cfg.http3, cfg.max_response_bytes
                );
                celer_server::serve(cfg, cancel).await.map(|()| EXIT_OK)
            }
            Some(Commands::Ramp(ramp_args)) => execute_ramp(&ramp_args, cancel).await,
            Some(Commands::Replay(rep_args)) => execute_replay(&rep_args, cancel).await,
            Some(Commands::Openapi(oa_args)) => execute_openapi(&oa_args, cancel).await,
            Some(Commands::Cluster(cluster_args)) => execute_cluster(&cluster_args, cancel).await,
            Some(Commands::Mcp(mcp_args)) => execute_mcp(&mcp_args).await,
            None => execute_run(&parsed.run, cancel).await,
            _ => unreachable!(),
        }
    });

    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

async fn execute_run(args: &RunArgs, cancel: CancellationToken) -> Result<i32, CelerError> {
    let (config, plan) = build_run_config_and_plan(args)?;
    let target_urls = plan.target_urls();
    config
        .guardrails
        .validate_pre_flight(&config, &target_urls)?;
    let engine_selected = resolve_engine_mode(&config, &plan)?;

    if config.dry_run {
        let mut stdout = std::io::stdout().lock();
        write_dry_run_plan(&config, &plan, engine_selected, args.json, &mut stdout)?;
        return Ok(EXIT_OK);
    }

    let stdout_format = if args.json {
        ReportFormat::Json
    } else if let Some(fmt) = args.format {
        fmt.into()
    } else {
        ReportFormat::Text
    };

    let (init_rps, init_vus) = match &config.load_model {
        LoadModel::OpenLoop { rate_rps, .. } => (*rate_rps, 50),
        LoadModel::ClosedLoop { concurrency, .. } => (0.0, *concurrency),
        LoadModel::Staged { stages, .. } => (stages.first().map_or(0.0, |s| s.target), 50),
        LoadModel::CapacityRamp { start_rps, .. } => (*start_rps, 50),
    };
    let control = LiveControl::new(init_rps, init_vus);

    let mut sinks: Vec<Box<dyn MetricsSink>> = Vec::new();

    // Optional live Prometheus `/metrics` server
    let prom_cancel = CancellationToken::new();
    let mut prom_handle = None;
    if let Some(addr) = args.metrics_addr {
        let exporter = PrometheusExporter::new();
        let (bound, handle) = exporter.spawn_server(addr, prom_cancel.clone()).await?;
        eprintln!("Prometheus metrics listening on http://{bound}/metrics");
        prom_handle = Some(handle);
        sinks.push(Box::new(exporter));
    }

    let web_ui_cancel = CancellationToken::new();
    let mut web_ui_handle = None;
    if let Some(addr) = args.web_ui_addr {
        let hub = WebUiHub::new(
            control.clone(),
            config.guardrails.clone(),
            args.web_ui_control,
        );
        let (bound, handle) = hub.spawn_server(addr, web_ui_cancel.clone()).await?;
        eprintln!(
            "Live Web UI listening on http://{bound}/ (control={})",
            args.web_ui_control
        );
        web_ui_handle = Some(handle);
        sinks.push(Box::new(hub));
    }

    // Optional interactive ratatui TUI (auto-disables on non-TTY, --no-tui, --json, TERM=dumb)
    let enable_tui = should_enable_tui(args.no_tui, stdout_format != ReportFormat::Text);
    let tui_done = CancellationToken::new();
    let mut tui_thread = None;
    if enable_tui {
        let step = &plan.scenarios[0].steps[0];
        let tui_cfg = TuiConfig {
            celer_version: env!("CARGO_PKG_VERSION").to_string(),
            method: step.method.clone(),
            target_url: redact_url(&step.url, config.redact_secrets),
            headers: step.headers.clone(),
            protocol: if config.protocol.http3
                || config.engine_mode == celer_core::EngineMode::Http3
            {
                "HTTP/3".into()
            } else if config.protocol.http2 {
                "HTTP/2".into()
            } else {
                "HTTP/1.1".into()
            },
            engine_label: format!("{engine_selected:?}"),
            duration: config.duration,
            load_model: config.load_model.clone(),
            guardrails: config.guardrails.clone(),
            redact_secrets: config.redact_secrets,
            monochrome: is_monochrome_env(),
            snapshot_dir: celer_core::paths::snapshots_dir(),
        };
        let app = Arc::new(Mutex::new(TuiApp::new(tui_cfg, control.clone())));
        sinks.push(Box::new(TuiSink::new(app.clone())));
        let c_tok = cancel.clone();
        let d_tok = tui_done.clone();
        tui_thread = Some(std::thread::spawn(move || {
            let _ = run_tui_loop(app, c_tok, d_tok);
        }));
    }

    let composite_sink = CompositeSink { sinks };
    let engine = CelerEngine::new();
    let report = engine
        .run(&config, &plan, &composite_sink, &control, cancel)
        .await;

    // Tear down TUI & Prometheus cleanly before printing final report to stdout.
    tui_done.cancel();
    if let Some(th) = tui_thread {
        let _ = th.join();
    }
    prom_cancel.cancel();
    if let Some(h) = prom_handle {
        let _ = h.await;
    }
    web_ui_cancel.cancel();
    if let Some(h) = web_ui_handle {
        let _ = h.await;
    }

    let report = report?;

    write_sidecar_outputs(
        &report,
        args.out_json.as_deref(),
        args.out_html.as_deref(),
        args.out_csv.as_deref(),
        args.out_junit.as_deref(),
        config.redact_secrets,
    )?;

    // Save to local history store unless opted out via --no-history / CELER_NO_HISTORY.
    let saved_entry = if config.save_history {
        HistoryStore::open_default()
            .and_then(|store| store.save_run(&report, args.tag.as_deref()))
            .ok()
    } else {
        None
    };

    let mut stdout = std::io::stdout().lock();
    write_formatted_report(&report, stdout_format, config.redact_secrets, &mut stdout)?;

    if let Some(entry) = saved_entry {
        let tip = format!(
            "Saved as run #{} — compare with: celer compare @prev @last",
            entry.id
        );
        if stdout_format == ReportFormat::Text {
            writeln!(stdout, "{tip}")?;
        } else {
            eprintln!("{tip}");
        }
    }

    Ok(report.verdict.exit_code)
}

async fn execute_attack(args: &AttackArgs, cancel: CancellationToken) -> Result<i32, CelerError> {
    let (config, plan) = build_run_config_and_plan(&args.run)?;
    let target_urls = plan.target_urls();
    config
        .guardrails
        .validate_pre_flight(&config, &target_urls)?;
    let engine_selected = resolve_engine_mode(&config, &plan)?;

    let step = &plan.scenarios[0].steps[0];
    let header = StreamHeader {
        celer_version: env!("CARGO_PKG_VERSION").to_string(),
        started_at: chrono::Utc::now(),
        target: redact_url(&step.url, config.redact_secrets),
        method: step.method.clone(),
        protocol: if config.protocol.http3 || config.engine_mode == celer_core::EngineMode::Http3 {
            "HTTP/3".into()
        } else if config.protocol.http2 {
            "HTTP/2".into()
        } else {
            "HTTP/1.1".into()
        },
        engine_used: engine_selected,
        worker_model: config.worker_model,
        workers: config.threads.unwrap_or(1),
        load_model: config.load_model.clone(),
        co_correction: config.co_correction,
    };

    let encoding = args.output_encoding.into();
    let out_path = args.output.clone();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<RequestSample>();

    let writer_handle = tokio::task::spawn_blocking(move || -> Result<(), CelerError> {
        let boxed_out: Box<dyn Write> = match out_path {
            Some(path) => Box::new(std::io::BufWriter::new(std::fs::File::create(path)?)),
            None => Box::new(std::io::BufWriter::new(std::io::stdout().lock())),
        };
        let mut sw = SampleStreamWriter::new(boxed_out, encoding, &header)?;
        while let Some(sample) = rx.blocking_recv() {
            sw.write_sample(&sample)?;
        }
        sw.flush()?;
        Ok(())
    });

    let engine = CelerEngine::new();
    let control = LiveControl::default();
    let sink = celer_core::NoopMetricsSink;
    let report = engine
        .run_streaming(&config, &plan, &sink, &control, cancel, tx)
        .await?;

    writer_handle
        .await
        .map_err(|e| CelerError::RuntimeFailure(format!("stream writer task failed: {e}")))??;

    Ok(report.verdict.exit_code)
}

fn execute_report(args: &ReportArgs) -> Result<i32, CelerError> {
    let mut thresholds = Vec::with_capacity(args.fail_if.len());
    for expr in &args.fail_if {
        thresholds.push(ThresholdRule::parse(expr)?);
    }

    let report = load_report_from_input(args.input.as_deref(), &thresholds)?;
    let redact = !args.show_secrets;

    write_sidecar_outputs(
        &report,
        args.out_json.as_deref(),
        args.out_html.as_deref(),
        args.out_csv.as_deref(),
        args.out_junit.as_deref(),
        redact,
    )?;

    let mut stdout = std::io::stdout().lock();
    write_formatted_report(&report, args.format.into(), redact, &mut stdout)?;
    Ok(report.verdict.exit_code)
}

fn execute_plot(args: &PlotArgs) -> Result<i32, CelerError> {
    let report = load_report_from_input(args.input.as_deref(), &[])?;
    let reporter = HtmlReporter {
        redact_secrets: !args.show_secrets,
    };
    if let Some(path) = &args.output {
        let mut file = std::io::BufWriter::new(std::fs::File::create(path)?);
        celer_core::Reporter::write_report(&reporter, &report, &mut file)?;
    } else {
        let mut stdout = std::io::stdout().lock();
        celer_core::Reporter::write_report(&reporter, &report, &mut stdout)?;
    }
    Ok(EXIT_OK)
}

fn load_report_from_input(
    input: Option<&Path>,
    thresholds: &[ThresholdRule],
) -> Result<RunReport, CelerError> {
    let mut raw = Vec::new();
    match input {
        Some(path) => {
            std::fs::File::open(path)?.read_to_end(&mut raw)?;
        }
        None => {
            std::io::stdin().lock().read_to_end(&mut raw)?;
        }
    }
    // Accept either a JSON RunReport directly OR a CELER1/NDJSON sample stream.
    if !raw.starts_with(celer_report::STREAM_MAGIC)
        && let Ok(mut report) = serde_json::from_slice::<RunReport>(&raw)
    {
        if !thresholds.is_empty() {
            report.verdict = celer_metrics::evaluate_verdict(
                &report,
                thresholds,
                false,
                report.verdict.saturation_reasons.clone(),
                report.metadata.interrupted,
            );
        }
        return Ok(report);
    }
    let stream = read_sample_stream(raw.as_slice())?;
    Ok(aggregate_samples_to_report(&stream, thresholds))
}

fn execute_compare(args: &CompareArgs) -> Result<i32, CelerError> {
    let store = HistoryStore::open_default()?;
    let (baseline, base_label) = store.load_report(&args.baseline)?;
    let (candidate, cand_label) = store.load_report(&args.candidate)?;

    let threshold_pct = parse_threshold_pct(&args.threshold)?;
    let mut gated_metrics = Vec::new();
    for tok in args.metrics.split(',') {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            gated_metrics.push(CompareMetricKind::parse(trimmed)?);
        }
    }
    if gated_metrics.is_empty() {
        gated_metrics = CompareOptions::default().gated_metrics;
    }

    let opts = CompareOptions {
        threshold_pct,
        confidence: args.confidence,
        gated_metrics,
        ..CompareOptions::default()
    };

    let cmp = compare_reports(&baseline, &candidate, base_label, cand_label, &opts);
    let format: CompareFormat = args.format.into();
    let use_color =
        format == CompareFormat::Text && std::io::stdout().is_terminal() && !is_monochrome_env();
    let mut stdout = std::io::stdout().lock();
    write_comparison(&cmp, format, use_color, &mut stdout)?;
    Ok(cmp.exit_code)
}

fn execute_history(args: &HistoryArgs) -> Result<i32, CelerError> {
    let store = HistoryStore::open_default()?;
    let mut stdout = std::io::stdout().lock();
    match &args.action {
        HistoryCommand::List { json } => {
            let entries = store.list()?;
            if *json {
                serde_json::to_writer_pretty(&mut stdout, &entries).map_err(|e| {
                    CelerError::RuntimeFailure(format!("JSON serialization error: {e}"))
                })?;
                writeln!(stdout)?;
            } else if entries.is_empty() {
                writeln!(stdout, "No benchmark runs recorded in history yet.")?;
            } else {
                writeln!(
                    stdout,
                    "{:<6} {:<20} {:>10} {:>10} {:>8} {:<6} {:<16} Target",
                    "ID", "Timestamp (UTC)", "RPS", "p99 (ms)", "Err %", "Status", "Tags"
                )?;
                writeln!(stdout, "{}", "-".repeat(96))?;
                for e in entries {
                    let tags = if e.tags.is_empty() {
                        "-".to_string()
                    } else {
                        e.tags.join(",")
                    };
                    let st = if e.passed { "PASS" } else { "FAIL" };
                    writeln!(
                        stdout,
                        "#{:<5} {:<20} {:>10.1} {:>10.2} {:>7.2}% {:<6} {:<16} {} {}",
                        e.id,
                        e.timestamp.format("%Y-%m-%d %H:%M:%S"),
                        e.rps_mean,
                        e.p99_ms,
                        e.error_rate * 100.0,
                        st,
                        tags,
                        e.method,
                        e.target
                    )?;
                }
            }
            Ok(EXIT_OK)
        }
        HistoryCommand::Tag { reference, name } => {
            let entry = store.tag_run(reference, name)?;
            writeln!(
                stdout,
                "Tagged run #{} as '@tag:{name}' ({} {})",
                entry.id, entry.method, entry.target
            )?;
            Ok(EXIT_OK)
        }
        HistoryCommand::Show { reference, json } => {
            let (report, _label) = store.load_report(reference)?;
            if *json {
                serde_json::to_writer_pretty(&mut stdout, &report).map_err(|e| {
                    CelerError::RuntimeFailure(format!("JSON serialization error: {e}"))
                })?;
                writeln!(stdout)?;
            } else {
                write_text_report(&report, &mut stdout)?;
            }
            Ok(EXIT_OK)
        }
        HistoryCommand::Prune { keep } => {
            let removed = store.prune(*keep)?;
            writeln!(
                stdout,
                "Pruned {removed} untagged run(s) from history (kept up to {keep} untagged + all tagged baselines)."
            )?;
            Ok(EXIT_OK)
        }
    }
}

fn execute_schema() -> Result<i32, CelerError> {
    let schema_json = generate_json_schema()?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{schema_json}")?;
    Ok(EXIT_OK)
}

fn write_sidecar_outputs(
    report: &RunReport,
    out_json: Option<&Path>,
    out_html: Option<&Path>,
    out_csv: Option<&Path>,
    out_junit: Option<&Path>,
    redact_secrets: bool,
) -> Result<(), CelerError> {
    if let Some(path) = out_json {
        let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
        write_formatted_report(report, ReportFormat::Json, redact_secrets, &mut f)?;
    }
    if let Some(path) = out_html {
        let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
        write_formatted_report(report, ReportFormat::Html, redact_secrets, &mut f)?;
    }
    if let Some(path) = out_csv {
        let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
        write_formatted_report(report, ReportFormat::Csv, redact_secrets, &mut f)?;
    }
    if let Some(path) = out_junit {
        let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
        write_formatted_report(report, ReportFormat::Junit, redact_secrets, &mut f)?;
    }
    Ok(())
}

/// Graceful double-Ctrl-C handler:
/// 1st SIGINT cancels dispatch and drains in-flight requests to render a partial report (exit 3);
/// 2nd SIGINT aborts immediately.
fn spawn_double_ctrl_c_handler(cancel: CancellationToken) {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!(
                "\nSIGINT received — draining in-flight requests (press Ctrl-C again to abort immediately)..."
            );
            cancel.cancel();
        }
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("\nSecond SIGINT received — aborting immediately.");
            std::process::exit(EXIT_INTERRUPTED);
        }
    });
}

async fn execute_ramp(args: &RampArgs, cancel: CancellationToken) -> Result<i32, CelerError> {
    let url = url::Url::parse(&args.target).map_err(|e| {
        CelerError::ParseError(format!("invalid ramp target URL '{}': {e}", args.target))
    })?;
    let plan = celer_core::ScenarioPlan::single_request(
        http::Method::GET,
        url,
        Vec::new(),
        bytes::Bytes::new(),
        true,
    )?;

    let mut cfg = celer_core::RunConfig::default();
    cfg.guardrails.allow_hosts = args.allow_host.clone();
    cfg.guardrails.max_rate = args.max_rate;
    for expr in &args.fail_if {
        cfg.thresholds.push(ThresholdRule::parse(expr)?);
    }
    let urls = plan.target_urls();
    cfg.guardrails.validate_pre_flight(&cfg, &urls)?;

    let step_duration = humantime::parse_duration(args.step_duration.trim()).map_err(|e| {
        CelerError::ParseError(format!(
            "invalid --step-duration '{}': {e}",
            args.step_duration
        ))
    })?;

    let opts = RampOptions {
        start_rps: args.start,
        step_rps: args.step,
        factor: args.factor,
        step_duration,
        max_rps: args.max_rps,
        refine: args.refine,
        max_refine_steps: 4,
    };

    let report = run_capacity_ramp(&cfg, &plan, &opts, cancel).await?;
    let mut stdout = std::io::stdout().lock();
    if args.json {
        serde_json::to_writer_pretty(&mut stdout, &report)
            .map_err(|e| CelerError::RuntimeFailure(format!("JSON serialization error: {e}")))?;
        writeln!(stdout)?;
    } else {
        write_ramp_text_report(&report, &mut stdout)?;
    }
    Ok(report.exit_code)
}

async fn execute_replay(args: &ReplayArgs, cancel: CancellationToken) -> Result<i32, CelerError> {
    let base_url = url::Url::parse(&args.base_url).map_err(|e| {
        CelerError::ParseError(format!("invalid --base-url '{}': {e}", args.base_url))
    })?;
    let file = std::fs::File::open(&args.log_file).map_err(|e| {
        CelerError::InvalidConfig(format!(
            "failed to open log '{}': {e}",
            args.log_file.display()
        ))
    })?;
    let parsed = parse_access_log(
        file,
        &base_url,
        args.speed,
        args.filter_method.as_deref(),
        true,
    )?;

    let mut cfg = celer_core::RunConfig::default();
    cfg.guardrails.allow_hosts = args.allow_host.clone();
    cfg.duration = None;
    let concurrency = args.concurrency.max(1);
    cfg.max_requests = Some(concurrency as u64); // 1 full replay pass per VU across all logged steps
    cfg.load_model = LoadModel::ClosedLoop {
        concurrency,
        think_time: None,
    };

    let engine = CelerEngine::new();
    let control = LiveControl::default();
    let sink = celer_core::NoopMetricsSink;
    let report = engine
        .run(&cfg, &parsed.plan, &sink, &control, cancel)
        .await?;

    write_sidecar_outputs(&report, args.out_json.as_deref(), None, None, None, true)?;
    let mut stdout = std::io::stdout().lock();
    let fmt = if args.json {
        ReportFormat::Json
    } else {
        ReportFormat::Text
    };
    write_formatted_report(&report, fmt, true, &mut stdout)?;
    Ok(report.verdict.exit_code)
}

async fn execute_openapi(args: &OpenApiArgs, cancel: CancellationToken) -> Result<i32, CelerError> {
    let raw = std::fs::read_to_string(&args.spec_file).map_err(|e| {
        CelerError::InvalidConfig(format!(
            "failed to read OpenAPI spec '{}': {e}",
            args.spec_file.display()
        ))
    })?;
    let base_url = match &args.base_url {
        Some(u) => Some(
            url::Url::parse(u)
                .map_err(|e| CelerError::ParseError(format!("invalid --base-url '{u}': {e}")))?,
        ),
        None => None,
    };
    let methods: Option<Vec<String>> = args
        .methods
        .as_ref()
        .map(|m| m.split(',').map(|s| s.trim().to_string()).collect());
    let overrides: Option<OpenApiOverrides> = match &args.override_file {
        Some(path) => {
            let txt = std::fs::read_to_string(path).map_err(|e| {
                CelerError::InvalidConfig(format!(
                    "failed to read --override-file '{}': {e}",
                    path.display()
                ))
            })?;
            Some(serde_yaml::from_str(&txt).map_err(|e| {
                CelerError::ParseError(format!("invalid OpenAPI override YAML: {e}"))
            })?)
        }
        None => None,
    };

    let plan = parse_openapi_spec(
        &raw,
        base_url.as_ref(),
        methods.as_deref(),
        overrides.as_ref(),
        true,
    )?;

    let mut cfg = celer_core::RunConfig::default();
    cfg.guardrails.allow_hosts = args.allow_host.clone();
    cfg.load_model = LoadModel::ClosedLoop {
        concurrency: args.concurrency.max(1),
        think_time: None,
    };
    if let Some(n) = args.requests {
        cfg.max_requests = Some(n);
        cfg.duration = None;
    } else if let Some(ref d) = args.duration {
        cfg.duration = Some(
            humantime::parse_duration(d.trim())
                .map_err(|e| CelerError::ParseError(format!("invalid --duration '{d}': {e}")))?,
        );
    } else {
        cfg.duration = Some(std::time::Duration::from_secs(5));
    }

    let engine = CelerEngine::new();
    let control = LiveControl::default();
    let sink = celer_core::NoopMetricsSink;
    let report = engine.run(&cfg, &plan, &sink, &control, cancel).await?;

    write_sidecar_outputs(&report, args.out_json.as_deref(), None, None, None, true)?;
    let mut stdout = std::io::stdout().lock();
    let fmt = if args.json {
        ReportFormat::Json
    } else {
        ReportFormat::Text
    };
    write_formatted_report(&report, fmt, true, &mut stdout)?;
    Ok(report.verdict.exit_code)
}

async fn execute_cluster(args: &ClusterArgs, cancel: CancellationToken) -> Result<i32, CelerError> {
    match &args.action {
        ClusterCommand::Worker(wargs) => {
            let worker_id = wargs.worker_id.clone().unwrap_or_else(|| {
                let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "worker".into());
                format!("{host}-{}", std::process::id())
            });
            let local_guardrails = celer_core::Guardrails {
                allow_hosts: wargs.allow_host.clone(),
                ..Default::default()
            };
            let cfg = WorkerConfig {
                coordinator: wargs.coordinator,
                worker_id,
                token: wargs.token.clone(),
                threads: wargs.threads,
                local_guardrails,
            };
            run_worker_once(&cfg, cancel).await?;
            Ok(EXIT_OK)
        }
        ClusterCommand::Run(cargs) => {
            let (config, plan) = build_run_config_and_plan(&cargs.run)?;
            let wait_timeout =
                humantime::parse_duration(cargs.wait_timeout.trim()).map_err(|e| {
                    CelerError::ParseError(format!(
                        "invalid --wait-timeout '{}': {e}",
                        cargs.wait_timeout
                    ))
                })?;
            let coord_cfg = CoordinatorConfig {
                listen: cargs.listen,
                expected_workers: cargs.workers.max(1),
                token: cargs.token.clone(),
                partition: match cargs.partition {
                    CliPartition::CoreWeighted => PartitionStrategy::CoreWeighted,
                    CliPartition::Equal => PartitionStrategy::Equal,
                },
                on_worker_loss: match cargs.on_worker_loss {
                    CliWorkerLoss::Abort => OnWorkerLoss::Abort,
                    CliWorkerLoss::Continue => OnWorkerLoss::Continue,
                },
                wait_timeout,
                start_barrier_delay: std::time::Duration::from_millis(200),
            };

            let control = LiveControl::default();
            let sink = celer_core::NoopMetricsSink;
            let report =
                run_coordinator(&coord_cfg, &config, &plan, &sink, &control, cancel).await?;

            write_sidecar_outputs(
                &report,
                cargs.run.out_json.as_deref(),
                cargs.run.out_html.as_deref(),
                cargs.run.out_csv.as_deref(),
                cargs.run.out_junit.as_deref(),
                config.redact_secrets,
            )?;

            let stdout_format = if cargs.run.json {
                ReportFormat::Json
            } else if let Some(fmt) = cargs.run.format {
                fmt.into()
            } else {
                ReportFormat::Text
            };
            let mut stdout = std::io::stdout().lock();
            write_formatted_report(&report, stdout_format, config.redact_secrets, &mut stdout)?;
            Ok(report.verdict.exit_code)
        }
    }
}

async fn execute_mcp(args: &McpArgs) -> Result<i32, CelerError> {
    let max_duration =
        match &args.max_duration {
            Some(raw) => Some(humantime::parse_duration(raw.trim()).map_err(|e| {
                CelerError::ParseError(format!("invalid --max-duration '{raw}': {e}"))
            })?),
            None => None,
        };
    let policy = McpPolicy::new(
        args.allow_host.clone(),
        args.max_rate,
        args.max_concurrency,
        args.max_requests,
        max_duration,
    );
    let server = McpServer::new(policy);
    server.serve_stdio().await?;
    Ok(EXIT_OK)
}
