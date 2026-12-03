# ADR 0007: Unified Scenario AST, Bytecode Templates, Memory-Mapped Feeders & Capacity Ramp

- **Status:** Accepted
- **Phase:** Phase 3

## Context

Supporting `curl` imports, Vegeta/Siege lists, multi-step YAML workflows, `.hurl` specs, Nginx/Apache/JSON access-log replay, and OpenAPI 3.x auto-testing without duplicating execution paths or degrading static-request throughput requires a single compiled IR and zero-`HashMap` runtime variable evaluation.

## Decision

1. **Single `ScenarioPlan` AST & Smart Auto-Detection (`celer-scenarios`):**
   - All input modes (`http(s)://`, `curl ...`, `--paste` clipboard, Vegeta `-t`, Siege `-f`, YAML workflows, `.hurl`, access logs, OpenAPI 3.x) compile upfront into `celer_core::ScenarioPlan`.
   - Static single-step plans stay on the untouched zero-allocation `LeanHttp1` fast path; multi-step, dynamic-template, weighted, feeder-backed, or capture/assertion plans route automatically to `celer_engine::scenario_exec`.
2. **Bytecode Templates & O(1) Weighted Sampling:**
   - `VarTable` interns variable names at compile time into dense integer slot IDs (`0..N`); `compile_template` emits flat `Vec<TemplateSegment>` (`Literal`, `Var(slot_id)`, `Generator(UuidV4 | RandInt | TimestampMs)`).
   - Workers render templates directly into reusable per-VU `BytesMut` scratch buffers via slice indexing (zero `HashMap` lookups on the hot path) and sample weighted scenarios in O(1) using a Vose `AliasTable`.
3. **Memory-Mapped Data Feeders (`MmapFeeder`):**
   - CSV, JSONL, and line feeders use `memmap2::Mmap` with pre-indexed byte line offsets (`Vec<(usize, usize)>`) supporting `round_robin`, `random`, and atomic `unique` strategies. The single `unsafe` `Mmap::map` call is isolated inside `celer-scenarios/src/feeder.rs`.
4. **Pre-Compiled Captures, Assertions & Chained Abort Semantics:**
   - Captures (`jsonpath:`, `regex:`, `header:`, `xpath:`) and assertions (`status`, `duration`, `header`, `jsonpath`, `body contains/matches`) are compiled once at startup. On any assertion or required-capture failure, the VU aborts the remainder of the iteration, increments `scenario_aborts` and `assertion_failures`, and proceeds cleanly to the next iteration.
5. **Automated Capacity Discovery (`celer ramp --refine`):**
   - Steps open-loop RPS linearly (`--step`) or exponentially (`--factor`) until an SLO gate or saturation breaches, then runs up to 4 binary-search refinement steps between `last_passing_rps` and `first_failing_rps` to pinpoint breaking-point RPS within ~5%.

## Consequences

- Adding new input formats requires only a parser into `ScenarioPlan` without modifying `celer-engine`.
- Static benchmarks retain `0` steady-state heap allocations while dynamic multi-step workflows run with bounded per-VU memory.
