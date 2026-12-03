//! Unified `~/.celer` home directory layout for all Celer state, configuration,
//! history, snapshots, reports, caches, and logs.

use std::path::{Path, PathBuf};

/// Environment variable that overrides the default `~/.celer` home directory.
pub const CELER_HOME_ENV: &str = "CELER_HOME";

/// Unified directory layout rooted at `~/.celer` (or `$CELER_HOME` when set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CelerPaths {
    root: PathBuf,
}

impl CelerPaths {
    /// Resolves the Celer home directory:
    /// 1. `$CELER_HOME` if set and non-empty.
    /// 2. `$HOME/.celer` (or `%USERPROFILE%\.celer` on Windows) if set and non-empty.
    /// 3. `<temp_dir>/.celer` as a last-resort fallback.
    #[must_use]
    pub fn resolve() -> Self {
        Self::resolve_from_env(
            std::env::var_os(CELER_HOME_ENV).map(PathBuf::from),
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from),
            std::env::temp_dir(),
        )
    }

    /// Deterministic resolver helper for testing without mutating process env.
    #[must_use]
    pub fn resolve_from_env(
        celer_home: Option<PathBuf>,
        user_home: Option<PathBuf>,
        fallback_temp: PathBuf,
    ) -> Self {
        let root = if let Some(ch) = celer_home
            && !ch.as_os_str().is_empty()
        {
            ch
        } else if let Some(home) = user_home
            && !home.as_os_str().is_empty()
        {
            home.join(".celer")
        } else {
            fallback_temp.join(".celer")
        };
        Self { root }
    }

    /// Creates a `CelerPaths` rooted at an explicit directory.
    #[must_use]
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root Celer home directory (`~/.celer`).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Global user configuration file (`~/.celer/celer.toml`).
    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.root.join("celer.toml")
    }

    /// Local benchmark run history directory (`~/.celer/history`).
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join("history")
    }

    /// Mid-run TUI snapshots and exported curl repro scripts (`~/.celer/snapshots`).
    #[must_use]
    pub fn snapshots_dir(&self) -> PathBuf {
        self.root.join("snapshots")
    }

    /// Generated reports directory (`~/.celer/reports`).
    #[must_use]
    pub fn reports_dir(&self) -> PathBuf {
        self.root.join("reports")
    }

    /// Cache directory (`~/.celer/cache`).
    #[must_use]
    pub fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    /// Logs directory (`~/.celer/logs`).
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }
}

/// Returns the resolved `~/.celer` root directory.
#[must_use]
pub fn celer_home() -> PathBuf {
    CelerPaths::resolve().root().to_path_buf()
}

/// Returns the global configuration file path (`~/.celer/celer.toml`).
#[must_use]
pub fn config_path() -> PathBuf {
    CelerPaths::resolve().config_path()
}

/// Returns the local run history directory (`~/.celer/history`).
#[must_use]
pub fn history_dir() -> PathBuf {
    CelerPaths::resolve().history_dir()
}

/// Returns the TUI snapshots and repro export directory (`~/.celer/snapshots`).
#[must_use]
pub fn snapshots_dir() -> PathBuf {
    CelerPaths::resolve().snapshots_dir()
}

/// Returns the reports directory (`~/.celer/reports`).
#[must_use]
pub fn reports_dir() -> PathBuf {
    CelerPaths::resolve().reports_dir()
}

/// Returns the cache directory (`~/.celer/cache`).
#[must_use]
pub fn cache_dir() -> PathBuf {
    CelerPaths::resolve().cache_dir()
}

/// Returns the logs directory (`~/.celer/logs`).
#[must_use]
pub fn logs_dir() -> PathBuf {
    CelerPaths::resolve().logs_dir()
}
