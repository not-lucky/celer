# ADR 0008: Default-Enabled `io_uring`, HTTP/3 (QUIC) & Isolated Lua 5.4 Backends

- **Status:** Accepted
- **Phase:** Phases 3–4

## Context

Advanced transport backends (Linux `io_uring`, QUIC/HTTP3) and embedded scripting (`mlua`) should work out of the box in standard builds while remaining cleanly feature-gated so minimal or custom builds can opt out via `--no-default-features`.

## Decision

1. **All Backends Enabled by Default:**
   - `celer-engine`: `default = ["io-uring", "http3"]`
   - `celer-scenarios`: `default = ["lua"]`
   - `celer-cli`: `default = ["mimalloc", "io-uring", "http3", "lua"]`
   - `celer-cluster` and `celer-mcp`: `default = ["io-uring", "http3"]`, forwarding to `celer-engine`. Neither crate calls the Lua VM, so they do not enable `lua`.
   - The optional backends are opt-out: the workspace dependency table declares `celer-engine`, `celer-scenarios`, `celer-cluster`, and `celer-mcp` with `default-features = false`, and each consumer re-enables what it needs through its own feature flags. Cargo ignores a member-level `default-features = false` unless the workspace declaration also carries it, so the opt-out key must live in the root manifest.
2. **Linux `io_uring` Backend (`io-uring`):**
   - Implemented behind `#[cfg(all(target_os = "linux", feature = "io-uring"))]` in `celer-engine::io_uring_backend` using the target-gated `io-uring` crate (`Send`/`Recv` SQEs over pre-allocated 64 KB buffers).
   - Probes `IoUring::new` at runtime (`probe_io_uring_available()`) and falls back gracefully to `epoll` (`LeanConnection`) if container seccomp policies block `io_uring_setup`.
3. **HTTP/3 (QUIC + UDP GSO/GRO) Backend (`http3`):**
   - Implemented behind `#[cfg(feature = "http3")]` in `celer-engine::http3_client` using `quinn` + `h3` + `h3-quinn` with ALPN `h3`, `rustls` + `aws-lc-rs`, and automatic UDP GSO/GRO via `quinn-udp`.
4. **Isolated Lua 5.4 VM (`lua`):**
   - Implemented behind `#[cfg(feature = "lua")]` in `celer-scenarios::lua_script` using vendored `mlua` (Lua 5.4, zero system `liblua` requirement).
   - `LuaWorkerVm` owns an isolated VM (zero cross-worker locks) exposing `wrk`-compatible `setup(worker_id)`, `request()`, `response(status, headers, body)`, and `done(summary)` hooks. It is a library API only: no worker owns one yet, and `celer run` rejects `.lua` targets. The `lua` feature therefore links Lua 5.4 into the default binary without a call site.
   - Wiring the VM into the request path is deliberately deferred: `mlua` is built without its `send` feature, so `Lua` is `!Send` and cannot be owned by the thread-per-core worker path, and every `request()`/`response()` call allocates `String`/`Vec` values, which would violate the zero-allocation steady-state hot-path invariant (ADR 0002). The `zero_alloc_hotpath` test covers parse+record only, so it would not catch such a regression.

## Consequences

- Standard `cargo build` and `cargo test --workspace` ship with `mimalloc`, `io_uring` (on Linux), HTTP/3, and Lua 5.4 enabled by default, while minimal builds can still opt out selectively with `--no-default-features`.
