# ADR 0001: Workspace Layout, Frozen `celer-core` Contracts & Build Toolchain

- **Status:** Accepted
- **Phase:** Phase 1
- **Spec Reference:** `01-architecture.md`, `10-roadmap-and-testing.md`

## Context

Celer is designed to scale across four implementation phases (core engine, TUI/reporting, scenario compilers + `io_uring`/HTTP3, distributed cluster + MCP) while enabling parallel development across disjoint crates without architectural drift or slow full-workspace rebuilds.

## Decision

1. **Five Phase 1 Crates with Strict Dependency Direction:**
   - `celer-core` holds all frozen domain types (`RunConfig`, `LoadModel`, `ScenarioPlan`, `RequestSample`, `PhaseTimings`, `RunReport`, `Verdict`, `Guardrails`, `LiveControl`, `CelerError`) and extension traits (`LoadEngine`, `ScenarioLoader`, `MetricsSink`, `Reporter`).
   - Feature crates (`celer-metrics`, `celer-engine`, `celer-server`) depend only on `celer-core` (plus `celer-metrics` where histograms are required). Sibling feature crates never depend on one another.
   - `celer-cli` is the sole composition root and binary entrypoint.
2. **Strict `unsafe` Isolation:**
   - `celer-core`, `celer-metrics`, and `celer-server` enforce `#![forbid(unsafe_code)]`.
   - Any `unsafe` is strictly isolated and documented in `celer-engine` (`TCP_QUICKACK` `setsockopt` on Linux, `getrusage` in the saturation watchdog) and `celer-cli` (`getrlimit` in `celer doctor`).
3. **Rust 2024 Edition (MSRV ≥ 1.85) + Dual `blaze` / `cargo` Toolchain:**
   - Root `Cargo.toml` sets `resolver = "3"`, `edition = "2024"`, and pins `[workspace.metadata.blaze]` for sub-second function-grain incremental local builds while keeping `cargo fmt` / `cargo clippy -D warnings` / `cargo test --workspace` as the authoritative CI merge gate.
   - `mimalloc` is enabled by default in `celer-cli` (via feature `mimalloc`) to eliminate allocator lock contention across worker threads during startup and handshakes, while remaining toggleable so `celer-engine` can run its custom `CountingAllocator` zero-allocation hot-path gate cleanly.

## Consequences

- Downstream phases (`celer-tui`, `celer-report`, `celer-scenarios`, `celer-cluster`, `celer-mcp`) can be added as workspace members without breaking `celer-core` types or `schema_version: 1` JSON contracts.
- Avoiding `RUSTC_WORKSPACE_WRAPPER` in `.cargo/config.toml` keeps `blaze` and `cargo` fully compatible.
