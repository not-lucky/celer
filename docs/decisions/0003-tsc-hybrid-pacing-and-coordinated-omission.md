# ADR 0003: TSC Hybrid Sleep/Spin Pacing & Coordinated Omission Correction

- **Status:** Accepted
- **Phase:** Phase 1
- **Spec Reference:** `02-load-models-and-pacing.md`

## Context

OS timer wheels (`epoll_wait`/`nanosleep`) introduce `50µs–1ms` wake jitter, which degrades open-loop pacing accuracy above ~10k RPS/core. Additionally, when a target server stalls under constant-rate load, naive clients slow down their dispatch loop and under-sample the stall (Coordinated Omission), hiding severe tail latency.

## Decision

1. **TSC Monotonic Timing (`quanta::Clock`):**
   - All request timestamps (`scheduled_at`, `sent_at`, `completed_at`) and `TimedIo` phase boundaries use `quanta::Clock::raw()` + `delta_as_nanos()`, avoiding syscall overhead on invariant-TSC CPUs while falling back safely on other architectures.
2. **Hybrid Sleep + Spin Pacer (`Pacer`):**
   - Each worker receives `R_w = R / W` and a deterministic initial phase stagger `(worker_idx / W) * (1 / R_w)` to prevent synchronized cross-core thundering-herd bursts.
   - When `next_deadline - now > 200µs`, the pacer yields via `tokio::time::sleep` (waking `150µs` early). Within the final `200µs` window, it spins tightly on `quanta::Clock` with `std::hint::spin_loop()`, eliminating timer-wheel jitter.
   - Supports both `Uniform` (`Δt = 1 / R_w`) and `Poisson` (`Δt = -ln(U) / R_w` via per-worker `SmallRng` seeded deterministically from `--seed ^ worker_idx`).
   - Reads `LiveControl` atomics or staged ramp targets only once per `10ms` epoch to keep atomic loads off the per-request hot path.
3. **Dual-Histogram Coordinated Omission Accounting:**
   - Open-loop workers maintain both `latency_raw` (`completed_at - sent_at`) and `latency_co` (`completed_at - scheduled_at`).
   - When `--max-in-flight` permits are exhausted during a target stall, `sent_at` advances relative to `scheduled_at` without allocating queued request structs, and `HdrHistogram::record_corrected_value(co_latency_ns, expected_interval_ns)` backfills omitted arrival ticks in O(1) memory.
4. **Background Generator Self-Saturation Watchdog:**
   - Samples `10ms` timer wake drift (`p99 > 5ms`), Unix process CPU via `getrusage` (`> 85%` for ≥ 3 consecutive `250ms` windows), and `EMFILE`/`ENFILE`/`EADDRNOTAVAIL` counters so client-side bottlenecks are surfaced explicitly rather than misreported as target latency.

## Consequences

- Accurate tail latency (`p99`–`p99.999`) under server stalls with bounded constant memory.
- Short sub-200µs spinning trades negligible idle CPU during high-rate open-loop runs for sub-microsecond arrival precision.
