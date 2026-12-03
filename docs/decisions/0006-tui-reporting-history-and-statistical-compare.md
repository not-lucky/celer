# ADR 0006: Interactive TUI, Multi-Format Reporting, Local History & Statistical Regression Detection

- **Status:** Accepted
- **Phase:** Phase 2

## Context

Raw terminal summaries are insufficient for live soak diagnostics, CI gating, and performance regression detection. At the same time, observability and reporting must never add locks or heap allocations to the request-execution hot path.

## Decision

1. **Decoupled 4-Panel `ratatui` Dashboard (`celer-tui`):**
   - `TuiApp` is a pure, terminal-independent state machine tested deterministically with `ratatui::backend::TestBackend`, rendered at 10 Hz off the hot path via `rtrb` SPSC snapshots (`MetricsSink`).
   - Provides four views (`Time Series`, `Heatmap & Hist`, `Status & Phases`, `Inspector`), guardrail-clamped `[`/`]` ±10% live load scaling via `LiveControl`, timestamped `m` bookmarks, `s` mid-run JSON snapshots, `c` Raw/CO latency toggle, `p` inspector freeze, and `e` redacted `curl` export.
   - Automatically disables when `stdout` is not a TTY, `--no-tui` or non-text stdout format is passed, or `TERM=dumb`, and degrades to monochrome when `NO_COLOR` is set.
2. **Multi-Format Reporting, Schema & Composable Pipelines (`celer-report`):**
   - Implements `TextReporter`, `JsonReporter` (`schema_version: 1`) + Draft 2020-12 JSON Schema (`schemars` via `celer schema`), `CsvReporter`, `MarkdownReporter`, `JunitReporter` (`<testsuite name="celer">`), zero-CDN offline `HtmlReporter` (inline SVG charts + Copy-as-cURL), and a live `PrometheusExporter` (`/metrics`).
   - `celer attack | celer report | celer plot` streams length-prefixed `CELER1` binary frames (JSON metadata header frame + compact `postcard` `RequestSample` frames, avoiding `postcard`'s lack of support for internally tagged enums like `LoadModel`) or NDJSON, auto-detected on read.
3. **Unified `~/.celer` Home & Local Run History (`CelerPaths`, `HistoryStore`):**
   - All Celer state lives under a single `~/.celer` home directory (overridable via `CELER_HOME`): `~/.celer/celer.toml` (global config fallback), `~/.celer/history` (secret-redacted `schema_version: 1` JSON reports), `~/.celer/snapshots` (mid-run TUI snapshots and exported curl repro scripts), `~/.celer/reports`, `~/.celer/cache`, and `~/.celer/logs`.
   - `HistoryStore` resolves `@last`/`@0`, `@prev`/`@1`, `@<N>`, `#<id>`, `@tag:<name>`, and file paths.
   - Auto-prunes untagged runs beyond retention (default `100`) while never auto-pruning tagged baselines.
4. **Statistical Regression Engine (`celer-metrics::compare`):**
   - Reconstructs exact bucketed distributions from embedded `histogram_v2_b64` / `co_histogram_v2_b64` blobs.
   - Evaluates Welch's t-test (mean latency & per-second RPS series), tie-corrected Mann-Whitney U, deterministic fixed-seed `B = 1000` bootstrap 95% CIs (`p50`, `p95`, `p99`, `p99.9`), two-proportion z-test (`error_rate`), and Tukey severe upper-tail outlier fences (`Q3 + 3 * IQR`).
   - Exits `4` (`EXIT_GATE_FAILED`) if any gated metric (`rps`, `p95`, `p99`, `error_rate` by default) is classified as `Regression` (`p < α`, CI excludes `0`, and degradation exceeds `--threshold`).

## Consequences

- `celer-tui` and `celer-report` enforce `#![forbid(unsafe_code)]` and remain completely decoupled from transport internals.
- Local runs require zero filename juggling (`celer compare @prev @last`), while CI pipelines get deterministic JUnit XML, Markdown PR diffs, and exit code `4` gating.
