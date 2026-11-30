# ADR 0002: Share-Nothing Thread-per-Core Runtime & Dual-Path Transport Engine

- **Status:** Accepted
- **Phase:** Phase 1
- **Spec Reference:** `01-architecture.md`, `03-transport-engine.md`

## Context

Conventional multi-threaded async load generators using work-stealing executors and shared connection pools suffer from cross-core cache-line bouncing, allocator contention, and per-request `http::Request` / `HeaderMap` heap allocations that cap loopback throughput well below bare-metal limits.

## Decision

1. **Share-Nothing Thread-per-Core Execution (`WorkerModel::ThreadPerCore` default):**
   - `CelerEngine` spawns `W` dedicated OS threads pinned to physical cores via `core_affinity::set_for_current`.
   - Each worker runs its own `tokio::runtime::Builder::new_current_thread()` + `LocalSet`, owning its `WorkerMetrics`, connection pools (`Rc<RefCell<...>>`), PRNG, and scratch buffers with zero `Arc<Mutex<_>>` on the hot path.
   - Fixed `-n <TOTAL>` request counts are pre-partitioned per worker and per VU at startup so there is zero shared atomic counter contention.
2. **Dual-Path Transport (`EngineMode::Auto`):**
   - **Lean SIMD HTTP/1.1 (`LeanConnection`):** Selected automatically for static HTTP/1.1 workloads without proxies/redirects. Pre-serializes the wire request once into immutable `Bytes`, reuses a 64 KB per-connection read slab, and parses responses on the stack via SIMD `httparse` (`[EMPTY_HEADER; 64]`) supporting `Content-Length`, incremental `Transfer-Encoding: chunked`, `Connection: close`, and HTTP/1.1 pipelining (`--pipeline K`). Steady-state keep-alive requests perform **0 heap allocations** (enforced by `crates/celer-engine/tests/zero_alloc_hotpath.rs`).
   - **Hyper 1.x Full RFC (`HyperConnection`):** Selected automatically for HTTP/2 (`h2c` prior knowledge + ALPN `h2`), proxies, redirects, or dynamic scenarios. Wraps sockets in `TimedIo<S>` to record nanosecond `req_write`, `ttfb`, and `body_read` boundaries with adaptive BDP flow-control windows.
3. **Low-Level Socket & TLS/DNS Tuning:**
   - Outbound TCP sockets are constructed via `socket2` with `TCP_NODELAY = true`, `SO_REUSEADDR = true`, Linux `TCP_QUICKACK = true`, and optional round-robin `--local-addr` binding for ephemeral port scaling.
   - TLS uses `rustls` with the `aws-lc-rs` hardware-accelerated provider and a per-context TLS 1.3 session cache (`ClientSessionMemoryCache`, disableable via `--no-tls-resumption`).
   - DNS uses `hickory-resolver` cached in an `arc_swap::ArcSwap<Vec<SocketAddr>>` for zero-lock hot-path resolution.
4. **Explicit Phase 3 Boundaries:**
   - `--http3` and `--worker-model io-uring` return explicit `CelerError::InvalidConfig` errors in Phase 1 rather than silently falling back, keeping behavior predictable until Phase 3 ships.

## Consequences

- Maximizes single-node throughput while preserving full RFC HTTP/2 compliance when needed.
- Using `LocalSet` per worker requires cleanly aborting auxiliary local tasks (such as the warmup reset timer) before unwrapping `Rc<RefCell<WorkerMetrics>>` at shutdown.
