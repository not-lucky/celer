use crate::template::VarTable;
use celer_core::CelerError;
use memmap2::Mmap;
use rand::Rng;
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Selection strategy for data feeders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeederStrategy {
    RoundRobin,
    Random,
    Unique,
}

impl FeederStrategy {
    pub fn parse(raw: &str) -> Result<Self, CelerError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "round_robin" | "round-robin" | "sequential" => Ok(Self::RoundRobin),
            "random" => Ok(Self::Random),
            "unique" => Ok(Self::Unique),
            other => Err(CelerError::ParseError(format!(
                "unknown feeder strategy '{other}'; expected round_robin | random | unique"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeederFormat {
    Csv,
    Jsonl,
    Lines,
}

enum BackingStore {
    Mmap(Mmap),
    Empty,
}

impl BackingStore {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Mmap(m) => m.as_ref(),
            Self::Empty => &[],
        }
    }
}

#[repr(align(64))]
struct PaddedCursor(AtomicUsize);

/// Memory-mapped data feeder with pre-indexed byte line offsets for low-RAM million-row datasets.
pub struct MmapFeeder {
    name: String,
    format: FeederFormat,
    strategy: FeederStrategy,
    backing: BackingStore,
    headers: Vec<String>,
    /// Byte offset spans `(start, end)` for each data row in `backing`.
    row_spans: Vec<(usize, usize)>,
    cursor: PaddedCursor,
}

impl MmapFeeder {
    /// Opens and memory-maps a CSV, JSONL, or plain-lines feeder file, pre-indexing row byte offsets.
    pub fn open(
        name: impl Into<String>,
        path: &Path,
        strategy: FeederStrategy,
    ) -> Result<Arc<Self>, CelerError> {
        let name = name.into();
        let file = File::open(path).map_err(|e| {
            CelerError::InvalidConfig(format!("failed to open feeder '{}': {e}", path.display()))
        })?;
        let meta = file.metadata()?;
        let backing = if meta.len() == 0 {
            BackingStore::Empty
        } else {
            // SAFETY: File is opened read-only and treated as an immutable byte slice for the
            // lifetime of the feeder.
            let mmap = unsafe { Mmap::map(&file) }.map_err(|e| {
                CelerError::RuntimeFailure(format!(
                    "failed to mmap feeder '{}': {e}",
                    path.display()
                ))
            })?;
            BackingStore::Mmap(mmap)
        };

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let format = match ext.as_str() {
            "csv" => FeederFormat::Csv,
            "jsonl" | "ndjson" => FeederFormat::Jsonl,
            _ => {
                // Sniff first non-empty line
                let first = first_non_empty_line(backing.as_bytes()).unwrap_or("");
                if first.starts_with('{') {
                    FeederFormat::Jsonl
                } else if first.contains(',') {
                    FeederFormat::Csv
                } else {
                    FeederFormat::Lines
                }
            }
        };

        let bytes = backing.as_bytes();
        let mut all_spans = index_non_empty_lines(bytes);
        let mut headers = Vec::new();
        if format == FeederFormat::Csv && !all_spans.is_empty() {
            let (s, e) = all_spans.remove(0);
            let header_line = std::str::from_utf8(&bytes[s..e]).map_err(|err| {
                CelerError::ParseError(format!(
                    "non-UTF-8 CSV header in '{}': {err}",
                    path.display()
                ))
            })?;
            headers = split_csv_row(header_line);
        }

        Ok(Arc::new(Self {
            name,
            format,
            strategy,
            backing,
            headers,
            row_spans: all_spans,
            cursor: PaddedCursor(AtomicUsize::new(0)),
        }))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn row_count(&self) -> usize {
        self.row_spans.len()
    }

    pub fn strategy(&self) -> FeederStrategy {
        self.strategy
    }

    /// Populates `slots` for the next row according to `self.strategy`.
    /// Returns `false` only when `FeederStrategy::Unique` is exhausted.
    pub fn next_into_slots<R: Rng>(
        &self,
        vars: &VarTable,
        slots: &mut [Option<String>],
        rng: &mut R,
    ) -> bool {
        let len = self.row_spans.len();
        if len == 0 {
            return false;
        }
        let idx = match self.strategy {
            FeederStrategy::RoundRobin => self.cursor.0.fetch_add(1, Ordering::Relaxed) % len,
            FeederStrategy::Random => rng.gen_range(0..len),
            FeederStrategy::Unique => {
                let i = self.cursor.0.fetch_add(1, Ordering::Relaxed);
                if i >= len {
                    return false;
                }
                i
            }
        };

        let (start, end) = self.row_spans[idx];
        let raw = &self.backing.as_bytes()[start..end];
        let Ok(line) = std::str::from_utf8(raw) else {
            return true;
        };

        match self.format {
            FeederFormat::Csv => {
                let fields = split_csv_row(line);
                for (col, val) in self.headers.iter().zip(fields) {
                    set_var_aliases(&self.name, col, &val, vars, slots);
                }
            }
            FeederFormat::Jsonl => {
                if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(line) {
                    for (k, v) in map {
                        let s = json_scalar_to_string(&v);
                        set_var_aliases(&self.name, &k, &s, vars, slots);
                    }
                }
            }
            FeederFormat::Lines => {
                let trimmed = line.trim();
                set_var_aliases(&self.name, "line", trimmed, vars, slots);
                set_var_aliases(&self.name, "value", trimmed, vars, slots);
                if let Some(slot) = vars.get(&self.name) {
                    slots[slot] = Some(trimmed.to_string());
                }
            }
        }
        true
    }
}

fn set_var_aliases(
    feeder_name: &str,
    col: &str,
    val: &str,
    vars: &VarTable,
    slots: &mut [Option<String>],
) {
    if let Some(slot) = vars.get(col) {
        slots[slot] = Some(val.to_string());
    }
    let qualified = format!("{feeder_name}.{col}");
    if let Some(slot) = vars.get(&qualified) {
        slots[slot] = Some(val.to_string());
    }
    // Common ergonomics: `user.<col>` when feeder is default-named `feed` or `users`.
    if feeder_name == "feed" || feeder_name == "users" {
        let user_q = format!("user.{col}");
        if let Some(slot) = vars.get(&user_q) {
            slots[slot] = Some(val.to_string());
        }
    }
}

fn json_scalar_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn first_non_empty_line(bytes: &[u8]) -> Option<&str> {
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            let mut end = i;
            if end > start && bytes[end - 1] == b'\r' {
                end -= 1;
            }
            if end > start && bytes[start..end].iter().any(|c| !c.is_ascii_whitespace()) {
                return std::str::from_utf8(&bytes[start..end]).ok().map(str::trim);
            }
            start = i + 1;
        }
    }
    if start < bytes.len() {
        let mut end = bytes.len();
        if end > start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        if end > start && bytes[start..end].iter().any(|c| !c.is_ascii_whitespace()) {
            return std::str::from_utf8(&bytes[start..end]).ok().map(str::trim);
        }
    }
    None
}

fn index_non_empty_lines(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            let mut end = i;
            if end > start && bytes[end - 1] == b'\r' {
                end -= 1;
            }
            if end > start && bytes[start..end].iter().any(|c| !c.is_ascii_whitespace()) {
                spans.push((start, end));
            }
            start = i + 1;
        }
    }
    if start < bytes.len() {
        let mut end = bytes.len();
        if end > start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        if end > start && bytes[start..end].iter().any(|c| !c.is_ascii_whitespace()) {
            spans.push((start, end));
        }
    }
    spans
}

/// RFC-4180-compatible single CSV row splitter handling quoted fields and escaped `""`.
fn split_csv_row(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                ',' => {
                    out.push(cur.trim().to_string());
                    cur.clear();
                }
                '"' if cur.trim().is_empty() => {
                    cur.clear();
                    in_quotes = true;
                }
                _ => cur.push(ch),
            }
        }
    }
    out.push(cur.trim().to_string());
    out
}
