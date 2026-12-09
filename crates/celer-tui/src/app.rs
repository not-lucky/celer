use celer_core::{
    Guardrails, LiveControl, LiveSnapshot, LoadModel, RequestSample, RunBookmark,
    SampledRequestRecord, redact_header_value, redact_url,
};
use celer_report::format_curl_from_record;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

const MAX_SERIES_POINTS: usize = 300;
const MAX_INSPECTOR_ITEMS: usize = 256;

/// Active TUI tab (see ADR 0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    TimeSeries = 0,
    HeatmapHist = 1,
    StatusPhases = 2,
    Inspector = 3,
}

impl TuiTab {
    pub fn next(self) -> Self {
        match self {
            Self::TimeSeries => Self::HeatmapHist,
            Self::HeatmapHist => Self::StatusPhases,
            Self::StatusPhases => Self::Inspector,
            Self::Inspector => Self::TimeSeries,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::TimeSeries => Self::Inspector,
            Self::HeatmapHist => Self::TimeSeries,
            Self::StatusPhases => Self::HeatmapHist,
            Self::Inspector => Self::StatusPhases,
        }
    }
}

/// Configuration metadata passed into `TuiApp` at startup.
#[derive(Debug, Clone)]
pub struct TuiConfig {
    pub celer_version: String,
    pub method: String,
    pub target_url: String,
    pub headers: Vec<(String, String)>,
    pub protocol: String,
    pub engine_label: String,
    pub duration: Option<Duration>,
    pub load_model: LoadModel,
    pub guardrails: Guardrails,
    pub redact_secrets: bool,
    pub monochrome: bool,
    pub snapshot_dir: PathBuf,
}

/// Deterministic, terminal-independent TUI state machine (testable via `ratatui::backend::TestBackend`).
pub struct TuiApp {
    pub cfg: TuiConfig,
    pub active_tab: TuiTab,
    pub use_co_latency: bool,
    pub inspector_frozen: bool,
    pub inspector_selected: usize,
    pub zoom_window: usize,
    pub latest: LiveSnapshot,
    pub rps_history: VecDeque<u64>,
    pub p50_history: VecDeque<u64>,
    pub p95_history: VecDeque<u64>,
    pub p99_history: VecDeque<u64>,
    /// Recent latency bucket slices for the live time × bucket density heatmap.
    pub heatmap_columns: VecDeque<Vec<u64>>,
    pub bookmarks: Vec<RunBookmark>,
    pub inspector: VecDeque<SampledRequestRecord>,
    pub status_message: Option<String>,
    pub bookmark_input: Option<String>,
    pub control: LiveControl,
    redacted_url: String,
    redacted_headers: Vec<(String, String)>,
}

impl TuiApp {
    pub fn new(cfg: TuiConfig, control: LiveControl) -> Self {
        let is_open = matches!(
            cfg.load_model,
            LoadModel::OpenLoop { .. } | LoadModel::Staged { .. }
        );
        let redacted_url = match Url::parse(&cfg.target_url) {
            Ok(u) => redact_url(&u, cfg.redact_secrets),
            Err(_) => cfg.target_url.clone(),
        };
        let redacted_headers: Vec<(String, String)> = cfg
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), redact_header_value(k, v, cfg.redact_secrets)))
            .collect();
        Self {
            cfg,
            active_tab: TuiTab::TimeSeries,
            use_co_latency: is_open,
            inspector_frozen: false,
            inspector_selected: 0,
            zoom_window: 120,
            latest: LiveSnapshot::default(),
            rps_history: VecDeque::with_capacity(MAX_SERIES_POINTS),
            p50_history: VecDeque::with_capacity(MAX_SERIES_POINTS),
            p95_history: VecDeque::with_capacity(MAX_SERIES_POINTS),
            p99_history: VecDeque::with_capacity(MAX_SERIES_POINTS),
            heatmap_columns: VecDeque::with_capacity(64),
            bookmarks: Vec::new(),
            inspector: VecDeque::with_capacity(MAX_INSPECTOR_ITEMS),
            status_message: None,
            bookmark_input: None,
            control,
            redacted_url,
            redacted_headers,
        }
    }

    /// Returns the secret-redacted target URL for safe display in the TUI header and inspector.
    pub fn redacted_url(&self) -> &str {
        &self.redacted_url
    }

    /// Ingests a new `LiveSnapshot` from the engine (off hot path).
    pub fn push_snapshot(&mut self, snap: LiveSnapshot) {
        let (p50, p95, p99) = if self.use_co_latency {
            (
                snap.co_p50_ms.unwrap_or(snap.p50_ms),
                snap.co_p95_ms.unwrap_or(snap.p95_ms),
                snap.co_p99_ms.unwrap_or(snap.p99_ms),
            )
        } else {
            (snap.p50_ms, snap.p95_ms, snap.p99_ms)
        };

        push_bounded(
            &mut self.rps_history,
            snap.interval_rps.round() as u64,
            MAX_SERIES_POINTS,
        );
        push_bounded(
            &mut self.p50_history,
            (p50 * 100.0).round() as u64,
            MAX_SERIES_POINTS,
        );
        push_bounded(
            &mut self.p95_history,
            (p95 * 100.0).round() as u64,
            MAX_SERIES_POINTS,
        );
        push_bounded(
            &mut self.p99_history,
            (p99 * 100.0).round() as u64,
            MAX_SERIES_POINTS,
        );

        if !snap.latency_buckets.is_empty() {
            let col: Vec<u64> = snap.latency_buckets.iter().map(|b| b.count).collect();
            push_bounded(&mut self.heatmap_columns, col, 64);
        }

        self.latest = snap;
    }

    /// Ingests a sampled slow or failed request into the inspector ring buffer (unless frozen).
    pub fn push_sample(&mut self, sample: &RequestSample) {
        if self.inspector_frozen {
            return;
        }
        let is_interesting = sample.error.is_some()
            || sample.status_code.is_some_and(|c| c >= 400)
            || !sample.assertions_passed
            || (sample.completed_at_ns.saturating_sub(sample.sent_at_ns) > 50_000_000);
        if !is_interesting && self.inspector.len() >= 16 {
            return;
        }

        let record = SampledRequestRecord {
            request_id: sample.request_id,
            method: self.cfg.method.clone(),
            url: self.redacted_url.clone(),
            headers: self.redacted_headers.clone(),
            status_code: sample.status_code,
            latency_ms: sample.completed_at_ns.saturating_sub(sample.sent_at_ns) as f64
                / 1_000_000.0,
            error: sample.error,
            phases: sample.phases,
            body_preview: None,
        };
        push_bounded(&mut self.inspector, record, MAX_INSPECTOR_ITEMS);
    }

    pub fn push_bookmark(&mut self, bm: RunBookmark) {
        self.bookmarks.push(bm);
    }

    /// Scales live target RPS (open-loop) or VUs (closed-loop) by `factor` (e.g. `0.9` or `1.1`),
    /// strictly enforcing `Guardrails::max_rate` / `max_concurrency`.
    pub fn scale_load(&mut self, factor: f64) {
        match self.cfg.load_model {
            LoadModel::OpenLoop { .. }
            | LoadModel::Staged { .. }
            | LoadModel::CapacityRamp { .. } => {
                let current = self.control.target_rps().max(1.0);
                let mut next = (current * factor).max(1.0);
                if let Some(max_r) = self.cfg.guardrails.max_rate {
                    next = next.min(max_r);
                }
                self.control.set_target_rps(next);
                self.status_message = Some(format!("Live target rate adjusted to {next:.1} RPS"));
            }
            LoadModel::ClosedLoop { .. } => {
                let current = self.control.target_vus().max(1);
                let mut next = ((current as f64) * factor).round() as usize;
                if factor > 1.0 && next <= current {
                    next = current + 1;
                } else if factor < 1.0 && next >= current {
                    next = current.saturating_sub(1);
                }
                next = next.max(1);
                if let Some(max_c) = self.cfg.guardrails.max_concurrency {
                    next = next.min(max_c);
                }
                self.control.set_target_vus(next);
                self.status_message =
                    Some(format!("Live target concurrency adjusted to {next} VUs"));
            }
        }
    }

    /// Drops a timestamped annotation bookmark at the current elapsed time.
    pub fn drop_bookmark(&mut self, label: impl Into<String>) -> RunBookmark {
        let lbl = label.into();
        let final_label = if lbl.trim().is_empty() {
            format!("bookmark #{}", self.bookmarks.len() + 1)
        } else {
            lbl.trim().to_string()
        };
        let bm = self
            .control
            .add_bookmark(self.latest.elapsed_secs, final_label);
        self.bookmarks.push(bm.clone());
        self.status_message = Some(format!(
            "Bookmark added at {:.1}s: {}",
            bm.elapsed_secs, bm.label
        ));
        bm
    }

    /// Saves a mid-run JSON snapshot to disk without stopping the benchmark.
    pub fn save_mid_run_snapshot(&mut self) -> Result<PathBuf, std::io::Error> {
        std::fs::create_dir_all(&self.cfg.snapshot_dir)?;
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let path = self
            .cfg
            .snapshot_dir
            .join(format!("celer-snapshot-{ts}.json"));
        let payload = serde_json::json!({
            "schema_version": celer_core::REPORT_SCHEMA_VERSION,
            "target": self.redacted_url,
            "method": self.cfg.method,
            "snapshot": self.latest,
            "bookmarks": self.bookmarks,
        });
        let bytes = serde_json::to_vec_pretty(&payload).unwrap_or_default();
        std::fs::write(&path, bytes)?;
        self.status_message = Some(format!("Saved snapshot to {}", path.display()));
        Ok(path)
    }

    /// Exports the currently selected inspector request as a minimal reproducible `curl` command.
    pub fn export_selected_curl(&mut self) -> Option<String> {
        let rec = self
            .inspector
            .get(self.inspector_selected)
            .or_else(|| self.inspector.back())?;
        let cmd = format_curl_from_record(rec, self.cfg.redact_secrets);
        let path = self
            .cfg
            .snapshot_dir
            .join(format!("celer-repro-{}.sh", rec.request_id));
        if std::fs::create_dir_all(&self.cfg.snapshot_dir).is_ok() {
            let _ = std::fs::write(&path, format!("#!/usr/bin/env sh\n{cmd}\n"));
            self.status_message = Some(format!("Exported curl to {}: {cmd}", path.display()));
        } else {
            self.status_message = Some(format!("curl: {cmd}"));
        }
        Some(cmd)
    }

    /// Handles a single keyboard event; returns `true` if the user requested graceful quit.
    pub fn handle_key(&mut self, key: KeyEvent, cancel: &CancellationToken) -> bool {
        // Handle inline bookmark label typing if active.
        if let Some(mut buf) = self.bookmark_input.take() {
            match key.code {
                KeyCode::Enter => {
                    self.drop_bookmark(buf);
                }
                KeyCode::Esc => {
                    self.status_message = Some("Bookmark cancelled".into());
                }
                KeyCode::Backspace => {
                    buf.pop();
                    self.bookmark_input = Some(buf);
                }
                KeyCode::Char(ch) => {
                    buf.push(ch);
                    self.bookmark_input = Some(buf);
                }
                _ => {
                    self.bookmark_input = Some(buf);
                }
            }
            return false;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            cancel.cancel();
            return true;
        }

        match key.code {
            KeyCode::Char('q') => {
                cancel.cancel();
                return true;
            }
            KeyCode::Char('1') => self.active_tab = TuiTab::TimeSeries,
            KeyCode::Char('2') => self.active_tab = TuiTab::HeatmapHist,
            KeyCode::Char('3') => self.active_tab = TuiTab::StatusPhases,
            KeyCode::Char('4') => self.active_tab = TuiTab::Inspector,
            KeyCode::Tab | KeyCode::Char('l') | KeyCode::Right => {
                self.active_tab = self.active_tab.next();
            }
            KeyCode::BackTab | KeyCode::Char('h') | KeyCode::Left => {
                self.active_tab = self.active_tab.prev();
            }
            KeyCode::Char('[') => self.scale_load(0.9),
            KeyCode::Char(']') => self.scale_load(1.1),
            KeyCode::Char('m') => {
                self.bookmark_input = Some(String::new());
                self.status_message =
                    Some("Type bookmark label and press Enter (Esc to cancel)".into());
            }
            KeyCode::Char('s') => {
                if let Err(e) = self.save_mid_run_snapshot() {
                    self.status_message = Some(format!("Snapshot failed: {e}"));
                }
            }
            KeyCode::Char('c') => {
                self.use_co_latency = !self.use_co_latency;
                let mode = if self.use_co_latency {
                    "CO-corrected"
                } else {
                    "Raw service"
                };
                self.status_message = Some(format!("Latency display switched to {mode}"));
            }
            KeyCode::Char('p') => {
                self.inspector_frozen = !self.inspector_frozen;
                self.status_message = Some(if self.inspector_frozen {
                    "Inspector frozen (traffic continues)".into()
                } else {
                    "Inspector unfrozen".into()
                });
            }
            KeyCode::Char('e') => {
                if self.export_selected_curl().is_none() {
                    self.status_message =
                        Some("No sampled request selected for curl export".into());
                }
            }
            KeyCode::Char('+') | KeyCode::Char('=') => {
                self.zoom_window = (self.zoom_window / 2).max(20);
            }
            KeyCode::Char('-') => {
                self.zoom_window = (self.zoom_window * 2).min(MAX_SERIES_POINTS);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if !self.inspector.is_empty() {
                    self.inspector_selected =
                        (self.inspector_selected + 1).min(self.inspector.len() - 1);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.inspector_selected = self.inspector_selected.saturating_sub(1);
            }
            _ => {}
        }
        false
    }
}

fn push_bounded<T>(deque: &mut VecDeque<T>, value: T, max_len: usize) {
    if deque.len() >= max_len {
        deque.pop_front();
    }
    deque.push_back(value);
}
