# ADR 0005: Pre-Socket Guardrails, Secret Redaction, Teardown & Exit Codes

- **Status:** Accepted
- **Phase:** Phase 1
- **Spec Reference:** `03-transport-engine.md`, `07-cli-and-configuration.md`, `08-security-guardrails-and-mcp.md`, `11-ux-qol-and-diagnostics.md`

## Context

Load testing tools can accidentally target production services, leak credentials into CI logs/artifacts, hang indefinitely on stuck sockets during shutdown, or return ambiguous exit codes that break CI pipelines.

## Decision

1. **Pre-Socket Guardrails & DNS Rebinding Defense:**
   - `Guardrails::validate_pre_flight` runs before any DNS lookup or socket creation, checking `allow_hosts` (exact, wildcard glob `*.domain`, IPv4/IPv6 CIDR), `max_rate`, `max_concurrency`, `max_requests` (including open-loop `rate * duration`), and `max_duration` (forbidding soak mode `-z 0` when set).
   - `DnsCache::resolve_fresh` calls `Guardrails::validate_resolved_ip` on every resolved IP address before dialing, preventing DNS rebinding bypasses when CIDR or `localhost` rules are active.
   - **Guardrail Tightening Rule:** When `celer.toml` defines stricter ceilings than CLI flags, `Guardrails::tighten_with` enforces the stricter limit unless `--override-guardrails` is explicitly passed.
2. **Default-On Secret Redaction:**
   - Sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`) and query parameters (`token`, `api_key`, `secret`, `password`, `sig`) are masked as `[REDACTED]` in reports and `--dry-run` output unless `--show-secrets` is passed.
3. **Prompt Connection Teardown & Double-`Ctrl-C`:**
   - When duration expires or the first `SIGINT` arrives, `CancellationToken` halts new dispatch and grants in-flight tasks up to `--drain-timeout` (default `2s`). Tasks still pending past the deadline are aborted and recorded as `TransportErrorKind::CancelledOnDrain`—explicitly excluded from latency percentiles so artificial aborts never skew `p99`.
   - A first `Ctrl-C` renders a complete partial report marked `[INTERRUPTED — partial run]` and exits `3`; a second `Ctrl-C` aborts immediately with exit `3`.
4. **Deterministic Semantic Exit Codes (`0`–`4`):**
   - `0` (`EXIT_OK`): Completed and all gates passed.
   - `1` (`EXIT_RUNTIME_ERROR`): Target unreachable, zero responses, runtime I/O error, or `--fail-on-saturation` triggered.
   - `2` (`EXIT_USAGE_OR_GUARDRAIL`): Invalid CLI/config/expression syntax or guardrail violation (zero packets sent).
   - `3` (`EXIT_INTERRUPTED`): Interrupted by user signal.
   - `4` (`EXIT_GATE_FAILED`): One or more `--fail-if` thresholds or assertions failed.

## Consequences

- CI pipelines and future Phase 4 MCP agents can rely on deterministic exit codes and safe-by-default host/secret protections from Phase 1 onward.
