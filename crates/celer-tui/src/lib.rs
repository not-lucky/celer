#![forbid(unsafe_code)]

pub mod app;
pub mod ui;

pub use app::{TuiApp, TuiConfig, TuiTab};

use celer_core::{CelerError, LiveSnapshot, MetricsSink, RequestSample, RunBookmark};
use crossterm::event::{self, Event};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io::IsTerminal;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Determines whether interactive TUI mode should activate (see ADR 0006).
pub fn should_enable_tui(no_tui: bool, json_stdout: bool) -> bool {
    if no_tui || json_stdout {
        return false;
    }
    if !std::io::stdout().is_terminal() {
        return false;
    }
    if matches!(std::env::var("TERM").ok().as_deref(), Some("dumb")) {
        return false;
    }
    true
}

/// Returns true if `NO_COLOR` is set in the environment.
pub fn is_monochrome_env() -> bool {
    std::env::var_os("NO_COLOR").is_some()
}

/// Thread-safe `MetricsSink` adapter feeding live snapshots & samples into `TuiApp`.
#[derive(Clone)]
pub struct TuiSink {
    app: Arc<Mutex<TuiApp>>,
}

impl TuiSink {
    pub fn new(app: Arc<Mutex<TuiApp>>) -> Self {
        Self { app }
    }

    pub fn app(&self) -> &Arc<Mutex<TuiApp>> {
        &self.app
    }
}

impl MetricsSink for TuiSink {
    fn on_snapshot(&self, snapshot: &LiveSnapshot) {
        if let Ok(mut guard) = self.app.lock() {
            guard.push_snapshot(snapshot.clone());
        }
    }

    fn on_sample(&self, sample: &RequestSample) {
        if let Ok(mut guard) = self.app.lock() {
            guard.push_sample(sample);
        }
    }

    fn on_bookmark(&self, bookmark: &RunBookmark) {
        if let Ok(mut guard) = self.app.lock() {
            guard.push_bookmark(bookmark.clone());
        }
    }
}

/// Runs the 10 Hz `ratatui` + `crossterm` event loop on a blocking thread until `done` or `cancel` fires.
pub fn run_tui_loop(
    app: Arc<Mutex<TuiApp>>,
    cancel: CancellationToken,
    done: CancellationToken,
) -> Result<(), CelerError> {
    struct RawModeGuard;
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let _ = disable_raw_mode();
            let mut out = std::io::stdout();
            let _ = crossterm::execute!(out, LeaveAlternateScreen);
        }
    }

    enable_raw_mode()?;
    let _guard = RawModeGuard;
    let mut stdout = std::io::stdout();
    crossterm::execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = (|| -> Result<(), CelerError> {
        let tick = Duration::from_millis(100); // 10 Hz off-hot-path render cadence
        while !done.is_cancelled() {
            if let Ok(guard) = app.lock() {
                terminal.draw(|f| ui::draw(f, &guard))?;
            }
            if event::poll(tick)?
                && let Event::Key(key) = event::read()?
                && let Ok(mut guard) = app.lock()
                && guard.handle_key(key, &cancel)
            {
                break;
            }
        }
        Ok(())
    })();

    let _ = terminal.show_cursor();
    res
}
