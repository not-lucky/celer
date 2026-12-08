# AGENTS.PROJECT.md

Project-specific rules, architecture, toolchain, and verification commands for **Celer** (`celer`). Complements the immutable base rules in `AGENTS.md`.

## 1. Stack, Toolchain & Build Environment
- **Language / Edition:** Rust `edition = "2024"`, `rust-version = "1.85"`, workspace resolver `3`.
- **Reproducible Shells (`flake.nix`):**
  - Dev/build/test shell: `nix develop path:. --command ...` (provides `rustc`, `cargo`, `rustfmt`, `clippy`, `pkg-config`, `cmake`).
  - Benchmark shell: `nix develop path:.#bench --command ...` (adds `wrk`, `oha`, `hey`, `vegeta`, `h2load`, `ab`, `siege`, `k6`, `bombardier`, `nodejs`, `openssl`, `gnuplot`, Python with `matplotlib`/`numpy`).
- **Build Artifact Location:** Keep `Cargo.lock` untracked/removed if ignored by sync rules, and set `CARGO_TARGET_DIR` outside tight working disks when needed (e.g., `CARGO_TARGET_DIR=/var/tmp/celer-target`; avoid `/tmp` if mounted `noexec`).
- **Release Profile (`Cargo.toml`):** Hybrid size/speed profile — global `opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, with `opt-level = 3` explicitly pinned on hot-path crates:
  - `celer-engine`, `celer-metrics`, `celer-scenarios`, `celer-server`, `httparse`, `memchr`, `hdrhistogram`, `tokio`, `hyper`, `h2`, `flate2`, `miniz_oxide`, `bytes`, `mio`, `quanta`, `socket2`, `rustls`, `tokio-rustls`, `crc32fast`, `simd-adler32`.
- **Workspace Lints:** `unsafe_op_in_unsafe_fn = "warn"`, `unused_qualifications = "warn"`, `clippy::undocumented_unsafe_blocks = "warn"`. Every `unsafe` block must carry an explicit `// SAFETY:` comment.

## 2. Workspace Architecture (10 Crates)
- `crates/celer-core`: Frozen shared contracts (`RunConfig`, `ScenarioPlan`, `RunReport`, `LoadEngine`, `MetricsSink`, `Guardrails`, `CelerError`, exit codes, secret redaction, HTTP/1.1 wire request builder).
- `crates/celer-metrics`: Cache-line-padded (`#[repr(align(64))]`) thread-local `WorkerMetrics`, compact auto-resizing `HdrHistogram` bounds (10 ms latency / 1 ms phase initial bounds, auto-resizing to 1 hr), single-pass `iter_recorded()` summarization (`summarize_histogram`, `summarize_phase`), lossless V2 base64 merge (`MetricsAggregator`), and Welch t-test comparison (`compare_reports`).
- `crates/celer-scenarios`: Scenario AST, O(1) Vose `AliasTable`, zero-alloc bytecode `TemplateSegment` rendering (`render_template`), `MmapFeeder` (CSV/JSONL/lines), cURL/Vegeta/Siege/Hurl/YAML/OpenAPI/access-log parsers, and isolated Lua 5.4 worker VM (`mlua`, optional feature).
- `crates/celer-engine`:
  - **Linux Raw `epoll` HTTP/1.1 Reactor (`epoll_http1.rs`):** Primary fast path on Linux for plaintext closed-loop `LeanHttp1` (including `--pipeline`, `--disable-keepalive`, `--decompress`, and uniform single-origin `--urls`). Runs one `epoll_wait` loop per worker core with a shared 128 KiB per-core read buffer, zero per-connection Tokio tasks/wakers/`LazyTimeout`/`RefCell` overhead, zero speculative `EAGAIN` `read(2)` syscalls, and single-`rdtsc` completion-to-dispatch reuse. Never run synchronously inside an `async fn` executor thread (always spawn on dedicated worker OS threads so in-process test servers are never starved).
  - **Async Lean HTTP/1.1 (`lean_http1.rs`):** Handles TLS HTTP/1.1, open-loop pacing, redirects, streaming (`celer attack`), think-time, and dynamic/stateful scenarios (`execute_with_body`). Shares `pub(crate)` framing/parsing helpers (`parse_response_headers`, `try_drain_chunked_in_slice`, `decompress_gzip_slice`, `classify_io_error`) with `epoll_http1.rs`.
  - **HTTP/2 & Hyper (`hyper_client.rs`):** `SharedH2Connection::run_batched_closed_loop` drives multiplexed `h2::client` streams per connection with lazy timeout sweeps, 1-in-16 strided phase sampling, and 2 MiB send buffers. Keep `h2::Connection` on its own `spawn_local` driver task (do not inline-poll it inside `poll_fn`, which regresses multi-connection `LocalSet` batching).
  - **Optional Backends:** `io_uring_backend.rs` (`--features io-uring`), `http3_client.rs` (`--features http3`), `pacer.rs` (TSC hybrid sleep/spin open-loop pacer), `watchdog.rs` (self-saturation monitor), `ramp.rs` (capacity ramp).
- `crates/celer-server`: Embedded target server (`celer server`) supporting `?size`, `?delay`, `?status`, `?header`, `?echo`, HTTP/1.1 + `h2c`, and offline live Web UI (`web_ui.rs`). `serve_with_listener` uses a direct Hyper handler (`handle_hyper_request`) with a zero-alloc fast path for empty and `?size=N` queries (bypassing per-request Axum `Router` cloning).
- `crates/celer-report`: Text, JSON, CSV, HTML, Markdown, JUnit, Prometheus, cURL export, `CELER1`/NDJSON sample streaming, and local history store.
- `crates/celer-tui`: Interactive `ratatui` terminal dashboard.
- `crates/celer-cluster`: Distributed coordinator/worker control plane with lossless V2 histogram merging.
- `crates/celer-mcp`: Guardrail-bounded MCP stdio server.
- `crates/celer-cli`: CLI entry point (`mimalloc` global allocator). Uses zero Tokio runtime for pure sync commands (`report`, `plot`, `compare`, `history`, `schema`, `doctor`, `init`, `completions`), a lightweight `current_thread` runtime for load/probe commands (`run`, `attack`, `ping`, `ramp`, `replay`, `openapi`), and a multi-thread runtime only for `server`, `cluster`, and `mcp`.

## 3. Core Invariants & Guardrails (Do Not Break)
See `docs/decisions/README.md` (ADRs 0001–0010) for full rationale. Key hard invariants:
1. **Zero-Allocation Hot-Path Gate:** `crates/celer-engine/tests/zero_alloc_hotpath.rs` asserts `0` heap allocations across 10,000 steady-state HTTP/1.1 parse + `WorkerMetrics::record_success` iterations. Any change to `WorkerMetrics::new` initial histogram bounds must keep typical latencies (e.g. 23 µs) within initial bounds so no resize occurs on the hot path.
2. **Pre-Socket Guardrails:** All target URLs and every redirect `Location` hop must pass `Guardrails::validate_pre_flight` / `validate_url` and `validate_resolved_ip` before opening sockets.
3. **Coordinated Omission Accounting:** In open-loop mode, `raw_latency_ns + queue_delay_ns` is recorded directly into `latency_co`; never also pass `expected_interval_ns` to `record_correct` in open-loop mode (prevents double-counting). `CancelledOnDrain` errors must remain excluded from latency histograms.
4. **Feature Isolation:** Optional backends (`io-uring`, `http3`, `lua`) are declared with `default-features = false` in root `[workspace.dependencies]` so `cargo build -p celer-cli --no-default-features` truly drops them.
5. **Secret Redaction:** Redact sensitive headers/URLs across all reports, sampled requests, history, TUI, and cURL exports unless `--show-secrets` is set.

## 4. Verification, Testing & Benchmarking Commands
- **Lint:**
  ```bash
  CARGO_INCREMENTAL=0 RUSTFLAGS="-C debuginfo=0" cargo clippy --workspace --all-targets
  ```
- **Full Test Suite (all 10 crates):**
  ```bash
  CARGO_INCREMENTAL=0 RUSTFLAGS="-C debuginfo=0" cargo test --workspace -- --test-threads=2
  ```
- **Release Binary:**
  ```bash
  cargo build --release -p celer-cli
  ```
- **Microbenchmarks:**
  ```bash
  cargo bench -p celer-engine
  cargo bench -p celer-metrics
  cargo bench -p celer-scenarios
  ```
- **Comparative Benchmark Suite (`nix develop path:.#bench`):**
  - Full suite (34 scenarios, ~12–15 min):
    ```bash
    python3 benchmarks/run_benchmarks.py --celer <path/to/celer>
    python3 benchmarks/generate_charts.py
    ```
  - Targeted subset + merge (recommended for fast iteration):
    ```bash
    python3 benchmarks/run_benchmarks.py --celer <path/to/celer> --scenarios http1_peak_c64 concurrency_scaling http1_pipelining http2_multiplex_sweep --merge
    python3 benchmarks/generate_charts.py
    ```
  - **Measurement discipline on 2-core loopback hosts:** Client and server share CPUs, causing significant single-trial RPS variance. Always evaluate changes using **3-trial medians** alongside **client CPU time per 100k requests (`ms CPU / 100k req` via `os.wait4()` `rusage`)** and test against an unchanged server baseline before optimizing `celer-server`.
