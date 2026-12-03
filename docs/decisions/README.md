# Architecture Decision Records (ADRs)

This directory documents the engineering decisions, trade-offs, and invariants across **Celer Phases 1–4**.

| ADR | Title | Status | Scope |
| --- | --- | --- | --- |
| [0001](./0001-workspace-layout-and-frozen-core-contracts.md) | Workspace Layout, Frozen `celer-core` Contracts & Build Toolchain | Accepted | Workspace, `celer-core`, `Cargo.toml` |
| [0002](./0002-thread-per-core-and-zero-alloc-lean-http1.md) | Share-Nothing Thread-per-Core Runtime & Dual-Path Transport Engine | Accepted | `celer-engine` |
| [0003](./0003-tsc-hybrid-pacing-and-coordinated-omission.md) | TSC Hybrid Sleep/Spin Pacing & Coordinated Omission Correction | Accepted | `celer-engine`, `celer-metrics` |
| [0004](./0004-cache-line-padded-metrics-and-lossless-merging.md) | Cache-Line-Padded Metrics, Lossless Merging & Root-Cause Verdict Engine | Accepted | `celer-metrics` |
| [0005](./0005-guardrails-secret-redaction-and-teardown.md) | Pre-Socket Guardrails, Secret Redaction, Teardown & Exit Codes | Accepted | `celer-core`, `celer-engine`, `celer-cli` |
| [0006](./0006-tui-reporting-history-and-statistical-compare.md) | Interactive TUI, Multi-Format Reporting, Local History & Statistical Regression Detection | Accepted | `celer-tui`, `celer-report`, `celer-metrics`, `celer-cli` |
| [0007](./0007-scenario-ast-bytecode-templates-and-feeders.md) | Unified Scenario AST, Bytecode Templates, Memory-Mapped Feeders & Capacity Ramp | Accepted | `celer-scenarios`, `celer-engine`, `celer-cli` |
| [0008](./0008-optional-io-uring-http3-and-lua-backends.md) | Default-Enabled `io_uring`, HTTP/3 (QUIC) & Isolated Lua 5.4 Backends | Accepted | `celer-engine`, `celer-scenarios`, `celer-cli` |
| [0009](./0009-distributed-cluster-and-lossless-v2-merge.md) | Distributed Coordinator/Worker Control Plane & Lossless V2 Histogram Merge | Accepted | `celer-cluster`, `celer-cli` |
| [0010](./0010-guardrail-bounded-mcp-and-offline-web-ui.md) | Guardrail-Bounded MCP Server & Offline Live WebSocket Web UI | Accepted | `celer-mcp`, `celer-server`, `celer-cli` |
