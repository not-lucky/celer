use crate::config::RunConfig;
use crate::error::CelerError;
use crate::metrics::{LiveSnapshot, RequestSample, RunBookmark, RunReport};
use crate::scenario::{ScenarioPlan, ScenarioSource};
use async_trait::async_trait;
use chrono::Utc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Cache-line-padded live control atomics shared between TUI/Web UI and workers.
#[repr(align(64))]
#[derive(Debug)]
pub struct PaddedAtomicU64(pub AtomicU64);

#[repr(align(64))]
#[derive(Debug)]
pub struct PaddedAtomicUsize(pub AtomicUsize);

#[repr(align(64))]
#[derive(Debug)]
pub struct PaddedAtomicBool(pub AtomicBool);

/// Lock-free live control handle read by workers once per 10ms pacing epoch.
#[derive(Debug, Clone)]
pub struct LiveControl {
    pub target_rps_x100: Arc<PaddedAtomicU64>,
    pub target_vus: Arc<PaddedAtomicUsize>,
    pub paused: Arc<PaddedAtomicBool>,
    bookmarks: Arc<Mutex<Vec<RunBookmark>>>,
}

impl LiveControl {
    pub fn new(initial_rps: f64, initial_vus: usize) -> Self {
        Self {
            target_rps_x100: Arc::new(PaddedAtomicU64(AtomicU64::new(
                (initial_rps.max(0.0) * 100.0) as u64,
            ))),
            target_vus: Arc::new(PaddedAtomicUsize(AtomicUsize::new(initial_vus))),
            paused: Arc::new(PaddedAtomicBool(AtomicBool::new(false))),
            bookmarks: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn target_rps(&self) -> f64 {
        self.target_rps_x100.0.load(Ordering::Relaxed) as f64 / 100.0
    }

    pub fn set_target_rps(&self, rps: f64) {
        self.target_rps_x100
            .0
            .store((rps.max(0.0) * 100.0) as u64, Ordering::Relaxed);
    }

    pub fn target_vus(&self) -> usize {
        self.target_vus.0.load(Ordering::Relaxed)
    }

    pub fn set_target_vus(&self, vus: usize) {
        self.target_vus.0.store(vus, Ordering::Relaxed);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.0.load(Ordering::Relaxed)
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.0.store(paused, Ordering::Relaxed);
    }

    /// Records a timestamped bookmark dropped interactively during the run.
    pub fn add_bookmark(&self, elapsed_secs: f64, label: impl Into<String>) -> RunBookmark {
        let bm = RunBookmark {
            elapsed_secs,
            label: label.into(),
            timestamp: Utc::now(),
        };
        if let Ok(mut guard) = self.bookmarks.lock() {
            guard.push(bm.clone());
        }
        bm
    }

    /// Returns a snapshot of all bookmarks recorded so far.
    pub fn bookmarks(&self) -> Vec<RunBookmark> {
        self.bookmarks.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Default for LiveControl {
    fn default() -> Self {
        Self::new(0.0, 50)
    }
}

#[async_trait]
pub trait LoadEngine: Send + Sync {
    async fn run(
        &self,
        config: &RunConfig,
        plan: &ScenarioPlan,
        sink: &dyn MetricsSink,
        control: &LiveControl,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<RunReport, CelerError>;
}

pub trait ScenarioLoader: Send + Sync {
    fn load(&self, source: &ScenarioSource) -> Result<ScenarioPlan, CelerError>;
}

pub trait MetricsSink: Send + Sync {
    fn on_snapshot(&self, snapshot: &LiveSnapshot);
    fn on_sample(&self, sample: &RequestSample);
    fn on_bookmark(&self, bookmark: &RunBookmark);
}

/// Default no-op sink used for headless or benchmark runs when no live UI is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopMetricsSink;

impl MetricsSink for NoopMetricsSink {
    fn on_snapshot(&self, _snapshot: &LiveSnapshot) {}
    fn on_sample(&self, _sample: &RequestSample) {}
    fn on_bookmark(&self, _bookmark: &RunBookmark) {}
}

pub trait Reporter: Send + Sync {
    fn format_name(&self) -> &'static str;
    fn write_report(
        &self,
        report: &RunReport,
        out: &mut dyn std::io::Write,
    ) -> Result<(), CelerError>;
}
