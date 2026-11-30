# ADR 0004: Cache-Line-Padded Metrics, Lossless Merging & Root-Cause Verdict Engine

- **Status:** Accepted
- **Phase:** Phase 1
- **Spec Reference:** `05-metrics-and-statistics.md`, `11-ux-qol-and-diagnostics.md`

## Context

High-throughput multi-core load generators often distort tail percentiles by averaging per-thread percentiles or lose RPS to false sharing on shared atomic counters and `HashMap` lookups for HTTP status codes.

## Decision

1. **Cache-Line-Padded Local State (`#[repr(align(64))] WorkerMetrics`):**
   - Every worker owns an isolated 64-byte-aligned `WorkerMetrics` struct using plain `u64` increments (zero atomic RMWs).
   - Standard HTTP status codes (`0..599`) increment a fixed stack/struct array `[u64; 600]` in O(1) with zero heap allocation; only non-standard codes `>= 600` spill into `other_status_counts: BTreeMap<u16, u64>`.
   - Per-second RPS buckets are pre-allocated up front for `expected_duration + 16` seconds.
2. **Lossless `HdrHistogram` Configuration & Merging:**
   - Every histogram uses `new_with_bounds(1, 3_600_000_000_000, 3)` (`1ns` to `1h`, 3 significant digits = `0.1%` precision, auto-resize enabled).
   - At run completion, `MetricsAggregator::aggregate` merges all worker histograms via `Histogram::add(&other)`—mathematically lossless; percentiles are never averaged.
   - Both `raw` and `co_corrected` histograms are serialized in lossless V2 binary format + base64 (`histogram_v2_b64`, `co_histogram_v2_b64`) inside `RunReport` (`schema_version: 1`) so Phase 2 `celer compare` and Phase 4 `celer cluster` can reconstruct exact distributions.
3. **Wait-Free Live Snapshot Transport:**
   - `snapshot_channel` uses `rtrb` (wait-free SPSC ring) so live TUI/Web UI consumers in Phase 2/4 can never backpressure or stall worker cores; slow consumers simply drop intermediate snapshots.
4. **Automated Plain-English Root-Cause Verdict Engine:**
   - Evaluates `--fail-if` gates and diagnoses primary bottlenecks in priority order: generator saturation → severe target stalls (`co.p99 > 3x raw.p99`) → low connection reuse with high handshake share → high DNS p99 share → server TTFB dominance → response body transfer dominance.

## Consequences

- Recording >1M samples/sec across cores adds zero lock contention and zero steady-state allocations.
- JSON reports carry full statistical fidelity for downstream regression testing without storing raw per-request arrays.
