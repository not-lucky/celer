use celer_core::{CelerError, RunReport};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Default maximum number of untagged runs retained in local history.
pub const DEFAULT_HISTORY_RETENTION: usize = 100;

/// Metadata record for a single stored run in `index.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: u64,
    pub filename: String,
    pub timestamp: DateTime<Utc>,
    pub target: String,
    pub method: String,
    pub rps_mean: f64,
    pub p99_ms: f64,
    pub error_rate: f64,
    pub passed: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HistoryIndex {
    next_id: u64,
    entries: Vec<HistoryEntry>,
}

/// Local benchmark history store (`~/.celer/history/`, respecting `CELER_HOME`).
#[derive(Debug, Clone)]
pub struct HistoryStore {
    root: PathBuf,
    max_untagged: usize,
}

impl HistoryStore {
    /// Opens the default history store under `~/.celer/history` (or `$CELER_HOME/history`).
    pub fn open_default() -> Result<Self, CelerError> {
        Ok(Self::with_dir(
            celer_core::paths::history_dir(),
            DEFAULT_HISTORY_RETENTION,
        ))
    }

    /// Creates a `HistoryStore` rooted at an explicit directory (ideal for tests and custom paths).
    pub fn with_dir(root: impl Into<PathBuf>, max_untagged: usize) -> Self {
        Self {
            root: root.into(),
            max_untagged: max_untagged.max(1),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn index_path(&self) -> PathBuf {
        self.root.join("index.json")
    }

    fn load_index(&self) -> Result<HistoryIndex, CelerError> {
        let path = self.index_path();
        if !path.exists() {
            return Ok(HistoryIndex {
                next_id: 1,
                entries: Vec::new(),
            });
        }
        let bytes = std::fs::read(&path)?;
        serde_json::from_slice(&bytes)
            .map_err(|e| CelerError::ParseError(format!("corrupt history index: {e}")))
    }

    fn save_index(&self, idx: &HistoryIndex) -> Result<(), CelerError> {
        std::fs::create_dir_all(&self.root)?;
        let bytes = serde_json::to_vec_pretty(idx).map_err(|e| {
            CelerError::RuntimeFailure(format!("failed to serialize history index: {e}"))
        })?;
        atomic_write_file(&self.index_path(), &bytes)?;
        Ok(())
    }

    /// Saves a secret-redacted `RunReport` into the history store with an optional tag,
    /// returning the assigned monotonic run entry.
    pub fn save_run(
        &self,
        report: &RunReport,
        tag: Option<&str>,
    ) -> Result<HistoryEntry, CelerError> {
        std::fs::create_dir_all(&self.root)?;
        let mut idx = self.load_index()?;
        let id = idx.next_id.max(1);
        idx.next_id = id + 1;

        let filename = format!("run-{id:06}.json");
        let file_path = self.root.join(&filename);
        let bytes = serde_json::to_vec_pretty(report).map_err(|e| {
            CelerError::RuntimeFailure(format!("failed to serialize run report: {e}"))
        })?;
        atomic_write_file(&file_path, &bytes)?;

        let primary = report
            .latency
            .co_corrected
            .as_ref()
            .unwrap_or(&report.latency.raw);

        let mut tags = Vec::new();
        if let Some(t) = tag {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                // Move tag uniquely to this run if previously used.
                for e in &mut idx.entries {
                    e.tags.retain(|existing| existing != trimmed);
                }
                tags.push(trimmed.to_string());
            }
        }

        let entry = HistoryEntry {
            id,
            filename,
            timestamp: report.metadata.finished_at,
            target: report.metadata.target.clone(),
            method: report.metadata.method.clone(),
            rps_mean: report.throughput.rps_mean,
            p99_ms: primary.p99_ms,
            error_rate: report.throughput.error_rate,
            passed: report.verdict.passed,
            tags,
        };
        idx.entries.push(entry.clone());

        // Auto-prune untagged runs beyond `max_untagged`, NEVER pruning tagged baselines.
        self.prune_index_in_place(&mut idx, self.max_untagged);
        self.save_index(&idx)?;
        Ok(entry)
    }

    /// Lists all saved history entries, newest first.
    pub fn list(&self) -> Result<Vec<HistoryEntry>, CelerError> {
        let mut entries = self.load_index()?.entries;
        entries.reverse();
        Ok(entries)
    }

    /// Attaches a tag name to an existing history reference (`@last`, `@prev`, `@<N>`, `#<id>`).
    pub fn tag_run(&self, reference: &str, tag: &str) -> Result<HistoryEntry, CelerError> {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            return Err(CelerError::InvalidConfig("tag name cannot be empty".into()));
        }
        let mut idx = self.load_index()?;
        let target_id = resolve_entry_id(&idx.entries, reference)?;
        for e in &mut idx.entries {
            e.tags.retain(|t| t != trimmed);
        }
        let entry = idx
            .entries
            .iter_mut()
            .find(|e| e.id == target_id)
            .ok_or_else(|| {
                CelerError::InvalidConfig(format!("history run '{reference}' not found"))
            })?;
        entry.tags.push(trimmed.to_string());
        let cloned = entry.clone();
        self.save_index(&idx)?;
        Ok(cloned)
    }

    /// Prunes untagged runs down to `keep_untagged` most recent (never removes tagged baselines).
    /// Returns the number of removed runs.
    pub fn prune(&self, keep_untagged: usize) -> Result<usize, CelerError> {
        let mut idx = self.load_index()?;
        let before = idx.entries.len();
        self.prune_index_in_place(&mut idx, keep_untagged);
        let removed = before.saturating_sub(idx.entries.len());
        self.save_index(&idx)?;
        Ok(removed)
    }

    fn prune_index_in_place(&self, idx: &mut HistoryIndex, keep_untagged: usize) {
        let untagged_count = idx.entries.iter().filter(|e| e.tags.is_empty()).count();
        if untagged_count <= keep_untagged {
            return;
        }
        let mut to_remove = untagged_count - keep_untagged;
        let mut kept = Vec::with_capacity(idx.entries.len() - to_remove);
        for entry in idx.entries.drain(..) {
            if to_remove > 0 && entry.tags.is_empty() {
                let _ = std::fs::remove_file(self.root.join(&entry.filename));
                to_remove -= 1;
            } else {
                kept.push(entry);
            }
        }
        idx.entries = kept;
    }

    /// Resolves a reference (file path OR `@last`, `@prev`, `@0`, `@1`, `@<N>`, `@tag:<name>`, `#<id>`)
    /// and loads the corresponding `RunReport` along with a human-readable label.
    pub fn load_report(&self, reference: &str) -> Result<(RunReport, String), CelerError> {
        if reference.starts_with('@') || reference.starts_with('#') {
            let idx = self.load_index()?;
            let id = resolve_entry_id(&idx.entries, reference)?;
            let entry = idx
                .entries
                .iter()
                .find(|e| e.id == id)
                .ok_or_else(|| CelerError::InvalidConfig(format!("run #{id} not found")))?;
            let path = self.root.join(&entry.filename);
            let bytes = std::fs::read(&path)?;
            let report: RunReport = serde_json::from_slice(&bytes).map_err(|e| {
                CelerError::ParseError(format!("invalid run report '{}': {e}", path.display()))
            })?;
            Ok((report, format!("{reference} (#{})", entry.id)))
        } else {
            let path = Path::new(reference);
            let bytes = std::fs::read(path).map_err(|e| {
                CelerError::InvalidConfig(format!("failed to read report '{reference}': {e}"))
            })?;
            let report: RunReport = serde_json::from_slice(&bytes).map_err(|e| {
                CelerError::ParseError(format!("invalid JSON report '{reference}': {e}"))
            })?;
            Ok((report, reference.to_string()))
        }
    }
}

fn resolve_entry_id(entries: &[HistoryEntry], reference: &str) -> Result<u64, CelerError> {
    if entries.is_empty() {
        return Err(CelerError::InvalidConfig(format!(
            "history is empty; cannot resolve '{reference}'"
        )));
    }
    if let Some(id_str) = reference.strip_prefix('#') {
        let id: u64 = id_str
            .parse()
            .map_err(|_| CelerError::ParseError(format!("invalid history run id '{reference}'")))?;
        return entries
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.id)
            .ok_or_else(|| CelerError::InvalidConfig(format!("history run #{id} not found")));
    }
    if reference == "@last" || reference == "@0" {
        return Ok(entries[entries.len() - 1].id);
    }
    if reference == "@prev" || reference == "@1" {
        if entries.len() < 2 {
            return Err(CelerError::InvalidConfig(
                "need at least 2 runs in history to resolve '@prev'".into(),
            ));
        }
        return Ok(entries[entries.len() - 2].id);
    }
    if let Some(tag) = reference.strip_prefix("@tag:") {
        return entries
            .iter()
            .rev()
            .find(|e| e.tags.iter().any(|t| t == tag))
            .map(|e| e.id)
            .ok_or_else(|| {
                CelerError::InvalidConfig(format!("no history run tagged '{tag}' found"))
            });
    }
    if let Some(num_str) = reference.strip_prefix('@') {
        let offset: usize = num_str.parse().map_err(|_| {
            CelerError::ParseError(format!(
                "invalid history alias '{reference}'; expected @last, @prev, @<N>, or @tag:<name>"
            ))
        })?;
        if offset >= entries.len() {
            return Err(CelerError::InvalidConfig(format!(
                "history alias '{reference}' out of range (only {} runs stored)",
                entries.len()
            )));
        }
        return Ok(entries[entries.len() - 1 - offset].id);
    }
    Err(CelerError::ParseError(format!(
        "unrecognized history reference '{reference}'"
    )))
}

static TMP_FILE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Atomically writes `bytes` to `dest` via a unique sibling temp file and rename.
fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<(), CelerError> {
    let seq = TMP_FILE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dest.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    if let Err(err) = std::fs::rename(&tmp, dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}
