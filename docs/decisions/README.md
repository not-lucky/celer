# Architecture Decision Records (ADRs)

This directory documents the engineering decisions, trade-offs, and invariants established during **Celer Phase 1**.

| ADR | Title | Status | Scope |
| --- | --- | --- | --- |
| [0001](./0001-workspace-layout-and-frozen-core-contracts.md) | Workspace Layout, Frozen `celer-core` Contracts & Build Toolchain | Accepted | Workspace, `celer-core`, `Cargo.toml` |
| [0002](./0002-thread-per-core-and-zero-alloc-lean-http1.md) | Share-Nothing Thread-per-Core Runtime & Dual-Path Transport Engine | Accepted | `celer-engine` |
| [0003](./0003-tsc-hybrid-pacing-and-coordinated-omission.md) | TSC Hybrid Sleep/Spin Pacing & Coordinated Omission Correction | Accepted | `celer-engine`, `celer-metrics` |
| [0004](./0004-cache-line-padded-metrics-and-lossless-merging.md) | Cache-Line-Padded Metrics, Lossless Merging & Root-Cause Verdict Engine | Accepted | `celer-metrics` |
| [0005](./0005-guardrails-secret-redaction-and-teardown.md) | Pre-Socket Guardrails, Secret Redaction, Teardown & Exit Codes | Accepted | `celer-core`, `celer-engine`, `celer-cli` |
