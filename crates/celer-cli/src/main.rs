mod cli;
mod doctor;
mod output;
mod ping;

use celer_core::{CelerError, EXIT_INTERRUPTED, EXIT_OK, LiveControl, LoadEngine, NoopMetricsSink};
use celer_engine::{CelerEngine, resolve_engine_mode};
use celer_server::ServerConfig;
use clap::Parser;
use cli::{Cli, Commands, RunArgs, build_run_config_and_plan};
use std::io::Write;
use std::process::ExitCode;
use tokio_util::sync::CancellationToken;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main]
async fn main() -> ExitCode {
    let parsed = Cli::parse();

    let cancel = CancellationToken::new();
    spawn_double_ctrl_c_handler(cancel.clone());

    let result = match parsed.command {
        Some(Commands::Run(run_args)) => execute_run(&run_args, cancel).await,
        Some(Commands::Ping(ping_args)) => ping::run_ping(&ping_args, cancel).await,
        Some(Commands::Server(srv_args)) => {
            let cfg = ServerConfig {
                listen: srv_args.listen,
                max_response_bytes: srv_args.max_response_bytes,
                so_reuseport: srv_args.so_reuseport,
                http2: srv_args.http2,
            };
            eprintln!(
                "celer server listening on http://{} (http2={}, max_response_bytes={})",
                cfg.listen, cfg.http2, cfg.max_response_bytes
            );
            celer_server::serve(cfg, cancel).await.map(|()| EXIT_OK)
        }
        Some(Commands::Doctor(doc_args)) => doctor::run_doctor(&doc_args),
        None => execute_run(&parsed.run, cancel).await,
    };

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
        output::write_dry_run_plan(&config, &plan, engine_selected, args.json, &mut stdout)?;
        return Ok(EXIT_OK);
    }

    let engine = CelerEngine::new();
    let control = LiveControl::default();
    let sink = NoopMetricsSink;

    let report = engine.run(&config, &plan, &sink, &control, cancel).await?;

    if let Some(out_path) = &args.out_json {
        let json_bytes = serde_json::to_vec_pretty(&report)
            .map_err(|e| CelerError::RuntimeFailure(format!("failed to serialize JSON: {e}")))?;
        std::fs::write(out_path, json_bytes)?;
    }

    let mut stdout = std::io::stdout().lock();
    if args.json {
        serde_json::to_writer_pretty(&mut stdout, &report)
            .map_err(|e| CelerError::RuntimeFailure(format!("failed to serialize JSON: {e}")))?;
        writeln!(stdout)?;
    } else {
        output::write_text_report(&report, &mut stdout)?;
    }

    Ok(report.verdict.exit_code)
}

/// Graceful double-Ctrl-C handler (spec 11-ux-qol-and-diagnostics.md Section 5):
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
