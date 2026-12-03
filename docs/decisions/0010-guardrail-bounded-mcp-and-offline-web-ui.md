# ADR 0010: Guardrail-Bounded MCP Server & Offline Live WebSocket Web UI

- **Status:** Accepted
- **Phase:** Phase 4

## Context

AI coding agents increasingly benchmark local and staging services autonomously, while human operators often prefer a browser dashboard during long soak tests. Both surfaces must preserve Celer's safety-by-default invariants (host allowlists, rate/concurrency/duration ceilings, secret redaction) and zero-CDN offline usability.

## Decision

1. **Guardrail-Bounded MCP Server (`celer-mcp`):**
   - Exposes a JSON-RPC 2.0 server over `stdio` (`celer mcp`) with `#![forbid(unsafe_code)]`, implementing `initialize`, `ping`, `tools/list`, and `tools/call` across six tools: `celer_dry_run`, `celer_ping`, `celer_run`, `celer_ramp`, `celer_compare`, and `celer_doctor`.
   - **Default-Deny Host Policy:** When `--allow-host` is omitted, defaults strictly to `["localhost", "127.0.0.1", "::1"]`.
   - **Immutable Startup Ceilings & Forced Redaction:** Enforces operator startup limits (safe defaults: `max_rate = 2000`, `max_concurrency = 100`, `max_duration = 60s`), disables `--override-guardrails` and `--show-secrets`, and serializes active runs via a single-permit `Semaphore` (`RunAlreadyInProgress`).
   - **Compact Response Hygiene:** Omits raw base64 histogram blobs (`histogram_v2_b64`, `co_histogram_v2_b64`) from inline MCP JSON while persisting full reports to local history / `report_path` and surfacing `verdict_summary`, `bottleneck_hint`, and `generator_saturated` at the top level.
2. **Embedded Offline Live WebSocket Web UI (`celer-server::WebUiHub`):**
   - Served via `--web-ui <ADDR>` as a single embedded HTML/CSS/JS bundle at `GET /` (zero external CDN requests) with 4 Hz `LiveSnapshot` streaming over `GET /ws/metrics`.
   - Live scaling (`POST /api/control`) is disabled by default (`403 Forbidden`) unless `--web-ui-control` is explicitly passed, and is always clamped by active `Guardrails`.
   - Supports live timeline bookmarks (`POST /api/bookmark`) and offline browser-side drag-and-drop comparison of saved `schema_version: 1` JSON reports.

## Consequences

- AI agents can safely run diagnostics, bounded load tests, capacity ramps, and statistical comparisons without ever reaching unauthorized hosts or leaking credentials into model context.
- Operators get a zero-dependency live browser dashboard that composes cleanly alongside TUI and Prometheus via `CompositeSink`.
