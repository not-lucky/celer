# Celer

**Celer** (`celer`) is a high-performance HTTP benchmarking and load-testing engine written in Rust (2024 Edition, MSRV ≥ 1.85). It combines a share-nothing thread-per-core transport engine, scientifically accurate latency statistics, declarative multi-step scenarios, live observability, distributed load generation, and guardrail-bounded AI agent integration in a single binary.

## Key Capabilities

- **Dual-Path & Next-Gen Transport Engine (`celer-engine`)**
  - **Lean SIMD HTTP/1.1 Fast Path:** Thread-per-core (`core_affinity`) runtime with pre-serialized `Bytes`, `httparse` parsing, pipelining, `socket2` tuning, and a verified **0-allocation** steady-state hot path.
  - **Linux `io_uring`:** Runtime-probed SQE/CQE transport (`io-uring`) with automatic fallback to `epoll` when restricted by container seccomp policies.
  - **HTTP/2 & HTTP/3:** `hyper` 1.x (`h2c` + ALPN `h2`) with nanosecond phase timings (`DNS`, `TCP`, `TLS`, `TTFB`, `Transfer`) and QUIC/HTTP3 (`quinn` + `h3` + `h3-quinn` with UDP GSO/GRO).
  - **TLS & DNS:** `rustls` + `aws-lc-rs` with session resumption, plus `hickory-resolver` + `arc-swap` lock-free DNS caching and pre-socket DNS rebinding protection.
- **Accurate Load Pacing & Statistics (`celer-metrics`)**
  - **TSC Hybrid Sleep/Spin Pacing:** `quanta` monotonic clock with open-loop constant-rate, Poisson, staged ramps, and closed-loop concurrency models.
  - **Coordinated Omission Correction:** Side-by-side raw and CO-corrected `HdrHistogram` recording (`1ns`–`1h`, 3 sigfigs) with cache-line-padded (`#[repr(align(64))]`) per-worker metrics and wait-free `rtrb` SPSC snapshots.
  - **Statistical Regression Detection & Verdict Engine:** Bootstrap confidence intervals + Mann–Whitney U tests (`celer compare`) and plain-English root-cause bottleneck diagnosis.
- **Scenarios, Replay & Capacity Discovery (`celer-scenarios`)**
  - Auto-detected inputs: URLs, `curl` commands (`--paste`), Vegeta/Siege target files, YAML workflows, `.hurl` suites, Nginx/JSON access logs (`celer replay`), and OpenAPI 3.x specs (`celer openapi`).
  - Bytecode-compiled templates, memory-mapped CSV/JSONL feeders, JSONPath/regex/header captures, assertions, and automated saturation discovery (`celer ramp --refine`).
  - The isolated per-worker Lua 5.4 VM (`wrk`-compatible `setup`/`request`/`response`/`done` hooks) ships as a `celer-scenarios` library API behind the `lua` feature. It is not wired into the `celer` runner, so the default build links Lua 5.4 without a call site and `celer run` rejects `.lua` inputs.
- **Observability, Reporting & History (`celer-tui`, `celer-report`, `celer-server`)**
  - Interactive `ratatui` TUI with live sparklines, latency heatmaps, request inspector, mid-run snapshots, and bookmarks.
  - Offline single-file HTML reports, versioned JSON (`schema_version: 1`), JUnit XML, CSV, Markdown, JSON Schema, Prometheus `/metrics` exporter, and an offline WebSocket Web UI (`--web-ui`).
  - Automatic local run history (`@last`, `@prev`, `@<N>`, `@tag:<name>`) with secret redaction by default.
- **Distributed Cluster & Guardrail-Bounded MCP (`celer-cluster`, `celer-mcp`)**
  - Coordinator/worker TCP cluster (`celer cluster coordinator` / `celer cluster worker`) with core-weighted or equal load partitioning, shared-secret authentication, and lossless V2 `HdrHistogram` merging.
  - JSON-RPC 2.0 stdio **MCP server** (`celer mcp`) with immutable startup guardrails, single-flight execution locks, and compact response hygiene for AI agents.

## Unified `~/.celer` Home Layout

All Celer configuration, run history, snapshots, reports, caches, and logs live under **`~/.celer`** (overridable via the `CELER_HOME` environment variable):

```text
~/.celer/
├── celer.toml    # Global user configuration & profiles (overridden by ./celer.toml when present)
├── history/      # Secret-redacted run reports and index (@last, @prev, @tag:<name>)
├── snapshots/    # Mid-run TUI JSON snapshots and exported curl repro scripts
├── reports/      # Default directory for generated report artifacts
├── cache/        # Local cache storage
└── logs/         # Local log storage
```

## Build & Features

All backends are **enabled by default** (`mimalloc`, `io-uring` on Linux, `http3`, and vendored `lua` 5.4 — no system `liblua` required):

```bash
# Build release binary with all features enabled
cargo build --release -p celer-cli

# Minimal build without optional backends
cargo build --release -p celer-cli --no-default-features --features mimalloc
```

The minimal build really does drop `io-uring`, `http3`, and `lua`: the optional backends are opt-in per crate, and `celer-cli` re-enables them through its own `io-uring` / `http3` / `lua` feature flags.

## Quickstart

```bash
# Check host OS tuning, ulimits, ephemeral ports, and resolved ~/.celer home
cargo run --release -p celer-cli -- doctor

# Start the embedded echo/delay/fault test server
cargo run --release -p celer-cli -- server --listen 127.0.0.1:8080

# Run a 1 RPS diagnostic ping waterfall
cargo run --release -p celer-cli -- ping http://127.0.0.1:8080/

# Closed-loop benchmark on the zero-allocation Lean HTTP/1.1 engine
cargo run --release -p celer-cli -- -c 64 -z 10s --engine lean http://127.0.0.1:8080/?size=128

# Open-loop constant-rate benchmark with Coordinated Omission correction & history tag
cargo run --release -p celer-cli -- --rate 5000 -z 10s --warmup 2s --tag baseline http://127.0.0.1:8080/?delay=5ms

# Statistically compare two runs (exits 4 on significant regression)
cargo run --release -p celer-cli -- compare @tag:baseline @last

# Automated capacity ramp with binary-search refinement
cargo run --release -p celer-cli -- ramp --start 100 --step 100 --max 2000 --refine http://127.0.0.1:8080/

# Scaffold ./celer.toml and starter YAML / .hurl scenarios
cargo run --release -p celer-cli -- init

# Start a local MCP server bounded to loopback
cargo run --release -p celer-cli -- mcp --allow-host 127.0.0.1 --max-rate 5000 --max-duration 30s
```

## Configuration & Guardrails

Copy `celer.toml.example` to `~/.celer/celer.toml` (global) or `./celer.toml` (project-local). Guardrails (`allow_hosts`, `max_rate`, `max_concurrency`, `max_duration`) are enforced **before** opening any socket, and CLI flags cannot widen `celer.toml` ceilings unless `--override-guardrails` is passed explicitly.

### Deterministic Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Benchmark completed and all thresholds / comparisons passed |
| `1` | Runtime or I/O failure |
| `2` | Invalid usage, parse error, or pre-socket guardrail violation |
| `4` | `--fail-if` threshold violation or statistically significant regression in `compare` |
| `130` | Interrupted via `Ctrl-C` |

## Workspace Architecture

| Crate | Responsibility | Safety |
| --- | --- | --- |
| `celer-core` | Frozen domain models, `CelerPaths` (`~/.celer`), guardrails, redaction, traits | `#![forbid(unsafe_code)]` |
| `celer-metrics` | Cache-line-padded `HdrHistogram`, CO backfill, SPSC snapshots, compare, verdicts | `#![forbid(unsafe_code)]` |
| `celer-scenarios` | Parsers (YAML, Hurl, curl, Vegeta, Siege, OpenAPI, logs), templates, feeders, Lua 5.4 | Documented `Mmap` only |
| `celer-engine` | Thread-per-core runtime, Lean HTTP/1.1, `io_uring`, Hyper HTTP/2, HTTP/3, TSC pacer, ramp | Documented OS/socket FFI only |
| `celer-server` | Embedded `axum` echo/delay/fault test server and offline WebSocket Web UI | `#![forbid(unsafe_code)]` |
| `celer-report` | Text, JSON, offline HTML, JUnit, CSV, Markdown, Prometheus, `~/.celer/history` | `#![forbid(unsafe_code)]` |
| `celer-tui` | `ratatui` live terminal dashboard, inspector, bookmarks, and snapshots | `#![forbid(unsafe_code)]` |
| `celer-cluster` | Coordinator/worker wire protocol, load partitioning, lossless V2 histogram merge | `#![forbid(unsafe_code)]` |
| `celer-mcp` | Guardrail-bounded JSON-RPC 2.0 MCP server for AI agents | `#![forbid(unsafe_code)]` |
| `celer-cli` | Thin `clap` CLI binary wiring all subcommands and `celer.toml` resolution | Documented `getrlimit` only |

Architecture Decision Records covering all design trade-offs live in [`docs/decisions/`](./docs/decisions/README.md) (ADRs 0001–0010).

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Dual-licensed under `MIT OR Apache-2.0`.

## Benchmarks

Celer includes both Rust hot-path microbenchmarks (`cargo bench --workspace`) and an end-to-end comparative benchmark suite ([`benchmarks/`](./benchmarks/README.md)) comparing Celer against `oha`, `wrk`, `h2load`, `hey`, `autocannon`, and `ab` across 7 scenarios (HTTP/1.1 peak throughput, concurrency scaling, payload sizes, pipelining, HTTP/2 `h2c`, open-loop constant-rate pacing with Coordinated Omission correction, and POST JSON).

```bash
# Enter reproducible Nix benchmark shell (includes wrk, oha, hey, h2load, ab, vegeta, python3)
nix develop .#bench

# Run Rust internal microbenchmarks
cargo bench --workspace

# Run full comparative benchmark suite and regenerate charts
cargo build --release -p celer-cli
python3 benchmarks/run_benchmarks.py --celer target/release/celer
python3 benchmarks/generate_charts.py
```

See [`benchmarks/RESULTS.md`](./benchmarks/RESULTS.md) for measured throughput, latency percentiles, Peak RSS memory footprints, and charts.
