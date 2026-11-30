# Celer — Phase 1 (Core Engine & MVP CLI)

**Celer** (`celer`) is a high-performance Rust (2024 Edition, MSRV ≥ 1.85) HTTP benchmarking and load-testing tool engineered for bare-metal throughput, scientifically accurate latency measurement, and modern developer ergonomics.

## Phase 1 Workspace Layout

- `crates/celer-core` — Frozen domain contracts (`RunConfig`, `LoadModel`, `ScenarioPlan`, `RequestSample`, `PhaseTimings`, `RunReport`, `Verdict`, `Guardrails`, `LiveControl`, `CelerError`, and core traits). `#![forbid(unsafe_code)]`.
- `crates/celer-metrics` — Cache-line-padded (`#[repr(align(64))]`) thread-local `HdrHistogram` recording (`1ns`–`1h`, 3 sigfigs), Coordinated Omission backfill, wait-free `rtrb` SPSC snapshot transport, lossless histogram merging, V2 base64 serialization, threshold evaluation, and plain-English bottleneck verdict diagnosis. `#![forbid(unsafe_code)]`.
- `crates/celer-engine` — Share-nothing thread-per-core engine pinned via `core_affinity`, Lean SIMD HTTP/1.1 fast path (`httparse` + pre-serialized `Bytes` + pipelining + `socket2` tuning), `hyper` 1.x HTTP/1.1 & HTTP/2 (`h2c` + ALPN `h2`) with `TimedIo` nanosecond phase instrumentation, `quanta` TSC hybrid sleep/spin pacer, `rustls` + `aws-lc-rs` TLS with session resumption, `hickory-resolver` + `arc-swap` lock-free DNS cache, generator self-saturation watchdog, and prompt `--drain-timeout` teardown.
- `crates/celer-server` — High-throughput embedded `axum` echo/delay/fault/size target server (`celer server`) with zero-copy static response slabs and an in-process test harness. `#![forbid(unsafe_code)]`.
- `crates/celer-cli` — Thin `clap` CLI binary (`celer run`, `celer ping`, `celer server`, `celer doctor`), `celer.toml` profile loading, terminal ASCII histogram/percentile summaries, versioned JSON output, and graceful double-`Ctrl-C` handling.
- `docs/decisions/` — Architecture Decision Records ([ADRs 0001–0005](./docs/decisions/README.md)) documenting workspace design, transport dual-pathing, TSC pacing, metrics invariants, and guardrails.

## Test Suite Coverage

| Layer | Location | Coverage |
| --- | --- | --- |
| **Core Functional** | `crates/celer-core/tests/functional_core.rs` | Stage/connect-to/TOML parsing, HTTP/1.1 wire formatting, host glob/CIDR & DNS rebinding guardrails, tightening rule, secret redaction, `--fail-if` grammar, exit codes, `LiveControl` alignment |
| **Metrics Functional** | `crates/celer-metrics/tests/functional_metrics.rs` | 64-byte alignment, warmup `reset()`, `CancelledOnDrain` exclusion, bounded inspector ring, wait-free `rtrb` SPSC snapshots, lossless merge & V2 base64 roundtrip, all 6 root-cause bottleneck verdict branches |
| **Server Functional** | `crates/celer-server/tests/functional_server.rs` | Embedded server `?size`, `?delay`, `?status`, `?header`, and `?echo=1` endpoints over live loopback TCP |
| **Engine Integration** | `crates/celer-engine/tests/integration_phase1.rs` | Exact count (`-n 500`), HTTP/1.1 pipelining, chunked encoding + `--disable-keepalive`, Hyper HTTP/2 (`h2c`), POST echo, warmup isolation, CO correction under stalls, Poisson & staged profiles, thresholds, timeouts, `CancelledOnDrain` teardown, engine auto-selection, and guardrails |
| **Zero-Alloc Gate** | `crates/celer-engine/tests/zero_alloc_hotpath.rs` | Custom counting `GlobalAlloc` asserting `0` steady-state heap allocations across 10,000 Lean HTTP/1.1 parse+record iterations |
| **CLI End-to-End** | `crates/celer-cli/tests/e2e_cli.rs` | Black-box `celer` binary tests for `doctor`, `--dry-run`, secret redaction/`--show-secrets`, `--allow-host` exit `2`, `--json`/`--out-json` `schema_version: 1`, `--fail-if` exit `4`, `ping`, `celer.toml` profiles, and guardrail tightening |

## Build & Test

### With `blaze` (fast incremental local builds)
```bash
blaze check
blaze test
blaze run -p celer-cli -- doctor
blaze build -p celer-cli
```

### With `cargo` (authoritative CI / cross-platform gate)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p celer-cli
```

## Quickstart

```bash
# 1. Check host OS tuning for high-RPS benchmarking
cargo run -p celer-cli -- doctor

# 2. Start the embedded echo/delay/fault test server
cargo run -p celer-cli -- server --listen 127.0.0.1:8080

# 3. Run a 1 RPS diagnostic ping waterfall
cargo run -p celer-cli -- ping http://127.0.0.1:8080/

# 4. Run a closed-loop benchmark with the Lean SIMD HTTP/1.1 engine
cargo run --release -p celer-cli -- -c 64 -z 10s --engine lean http://127.0.0.1:8080/?size=128

# 5. Run an open-loop constant-rate benchmark with Coordinated Omission correction
cargo run --release -p celer-cli -- --rate 5000 -z 10s --warmup 2s http://127.0.0.1:8080/?delay=5ms
```
