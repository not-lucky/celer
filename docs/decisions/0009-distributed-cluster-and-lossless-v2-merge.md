# ADR 0009: Distributed Coordinator/Worker Control Plane & Lossless V2 Histogram Merge

- **Status:** Accepted
- **Phase:** Phase 4

## Context

Single-node load generators eventually saturate local CPU, NIC, or ephemeral port limits. Horizontal scaling across worker nodes must preserve synchronized load start, topology-aware partitioning, live cluster-wide scaling, and mathematically exact percentile aggregation without introducing external build dependencies (`protoc`) or hot-path coordination overhead.

## Decision

1. **Framed Bidirectional Control Plane (`celer-cluster`):**
   - Uses length-prefixed JSON frames (`u32` LE length + payload, capped at 64 MiB) over persistent `TCP_NODELAY` streams with `#![forbid(unsafe_code)]`.
   - `CoordinatorMsg` and `WorkerMsg` use serde's externally-tagged enum representation (rather than internal `#[serde(tag = "type")]`) so `RunReport`'s `BTreeMap<u16, u64>` (`status_codes`) deserializes directly without `serde::__private::Content` buffering errors.
   - Enforces constant-time `--token` verification (`tokens_match`) and major.minor `celer_version` compatibility (`versions_compatible`).
2. **6-Phase Synchronized Lifecycle:**
   - **Registration** (`WorkerHello` / `Welcome`), **5-round Clock Sync** (`ClockPing` / `ClockPong` estimating RTT and `Δ_clock`), **Topology-Aware Plan Dispatch** (`CoreWeighted` or `Equal` using largest-remainder integer partitioning so exact `-n` totals are preserved), **Start Barrier** (`Go { start_at_utc_ns }`), **Streaming & Live Control** (`LiveUpdate`, `Heartbeat`, `AdjustLoad`, `--on-worker-loss abort|continue`), and **Final Merge**.
   - Workers retry initial `ConnectionRefused` briefly during concurrent startup and recompile static HTTP/1.1 wire slabs after `StartPlan` deserialization (since `ScenarioStep::compiled` is `#[serde(skip)]`) so distributed workers execute on the zero-allocation `LeanHttp1` fast path.
3. **Mathematically Lossless V2 Histogram Merge (`merge_worker_reports`):**
   - Percentiles are never averaged across nodes. Every worker encodes `latency_raw` and `latency_co` via `HdrHistogram` V2 + base64; the coordinator decodes and merges them via `Histogram::add`, matching single-node `p50`–`p99.999` accuracy within `0.1%`.
   - Any worker saturation is rolled up into the unified `Verdict` with the exact `worker_id`.

## Consequences

- `celer-cluster` adds zero locks or allocations to worker data-plane cores and compiles cleanly across Linux, macOS, and Windows without codegen tooling.
- Distributed runs produce identical `schema_version: 1` `RunReport`s compatible with `celer compare`, HTML/JUnit/CSV/Markdown reporters, and local history.
