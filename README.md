# Celer

[![CI](https://github.com/not-lucky/celer/actions/workflows/ci.yml/badge.svg)](https://github.com/not-lucky/celer/actions/workflows/ci.yml)
[![Release](https://github.com/not-lucky/celer/actions/workflows/release.yml/badge.svg)](https://github.com/not-lucky/celer/actions/workflows/release.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**Celer** (`celer`) is a single-binary HTTP/1.1, HTTP/2, and HTTP/3 benchmarking and load-testing tool. It handles everything from quick one-liner endpoint checks to constant-rate open-loop testing with Coordinated Omission correction, multi-step stateful workflows, automated capacity discovery, live terminal and web dashboards, statistical regression gating in CI, distributed multi-node load generation, and guardrail-bounded AI agent integration.

---

## Table of Contents

1. [What Celer Can Do](#what-celer-can-do)
2. [Installation](#installation)
   - [Prebuilt Linux Binaries](#prebuilt-linux-binaries)
   - [Build from Source](#build-from-source)
   - [Shell Completions](#shell-completions)
3. [Quickstart](#quickstart)
4. [Core Concepts](#core-concepts)
   - [Load Models: Closed-Loop vs. Open-Loop vs. Staged](#load-models-closed-loop-vs-open-loop-vs-staged)
   - [Coordinated Omission (CO) Correction](#coordinated-omission-co-correction)
   - [Warmup, Duration, Soak Mode & Graceful Shutdown](#warmup-duration-soak-mode--graceful-shutdown)
   - [Protocols, Engines & Worker Models](#protocols-engines--worker-models)
5. [Running Load Tests (`celer` / `celer run`)](#running-load-tests-celer--celer-run)
   - [Smart Input Auto-Detection](#smart-input-auto-detection)
   - [Request Building Options](#request-building-options)
   - [Load, Pacing & Timing Options](#load-pacing--timing-options)
   - [Protocol, TLS, DNS & Network Options](#protocol-tls-dns--network-options)
   - [Output, History & Guardrail Options](#output-history--guardrail-options)
6. [Multi-Step Scenarios, Feeders & Scripting](#multi-step-scenarios-feeders--scripting)
   - [YAML Workflows](#yaml-workflows)
   - [Template Placeholders & Built-in Generators](#template-placeholders--built-in-generators)
   - [Data Feeders (CSV, JSONL, Plain Lines)](#data-feeders-csv-jsonl-plain-lines)
   - [Response Captures](#response-captures)
   - [Response Assertions](#response-assertions)
   - [Hurl Suites (`.hurl`)](#hurl-suites-hurl)
   - [Importing `curl` Commands & Clipboard](#importing-curl-commands--clipboard)
   - [Vegeta Targets & Siege URL Lists](#vegeta-targets--siege-url-lists)
   - [Lua 5.4 Scripting (`--lua`)](#lua-54-scripting---lua)
7. [Specialized Commands](#specialized-commands)
   - [Composable Streaming (`attack`, `report`, `plot`)](#composable-streaming-attack-report-plot)
   - [Automated Capacity Discovery (`celer ramp`)](#automated-capacity-discovery-celer-ramp)
   - [Access Log Replay (`celer replay`)](#access-log-replay-celer-replay)
   - [OpenAPI 3.x Load Testing (`celer openapi`)](#openapi-3x-load-testing-celer-openapi)
   - [Phase-Timing Diagnostic Probe (`celer ping`)](#phase-timing-diagnostic-probe-celer-ping)
   - [Embedded Test Target Server (`celer server`)](#embedded-test-target-server-celer-server)
   - [System Readiness Audit (`celer doctor`)](#system-readiness-audit-celer-doctor)
   - [Project Scaffolding (`celer init`)](#project-scaffolding-celer-init)
   - [JSON Report Schema (`celer schema`)](#json-report-schema-celer-schema)
8. [Live Observability](#live-observability)
   - [Interactive Terminal Dashboard (TUI)](#interactive-terminal-dashboard-tui)
   - [Live Browser Web UI (`--web-ui`)](#live-browser-web-ui---web-ui)
   - [Prometheus Metrics Exporter (`--metrics`)](#prometheus-metrics-exporter---metrics)
9. [Reports, Run History & Statistical Comparison](#reports-run-history--statistical-comparison)
   - [Output Formats & Exporting Multiple Files](#output-formats--exporting-multiple-files)
   - [Local Run History (`celer history`)](#local-run-history-celer-history)
   - [Statistical Diff & Regression Gating (`celer compare`)](#statistical-diff--regression-gating-celer-compare)
10. [Configuration (`celer.toml`) & Named Profiles](#configuration-celertoml--named-profiles)
11. [Safety Guardrails, SLO Gates & Secret Redaction](#safety-guardrails-slo-gates--secret-redaction)
    - [Pre-Socket Guardrails & `--dry-run`](#pre-socket-guardrails----dry-run)
    - [SLO Failure Gates (`--fail-if`)](#slo-failure-gates---fail-if)
    - [Generator Saturation Detection](#generator-saturation-detection)
    - [Automatic Secret Redaction](#automatic-secret-redaction)
12. [Distributed Load Testing (`celer cluster`)](#distributed-load-testing-celer-cluster)
13. [AI Agent Integration via MCP (`celer mcp`)](#ai-agent-integration-via-mcp-celer-mcp)
14. [Environment Variables, Data Directory & Exit Codes](#environment-variables-data-directory--exit-codes)
15. [CI/CD Integration Recipes](#cicd-integration-recipes)
16. [License](#license)

---

## What Celer Can Do

- **Benchmark any HTTP/1.1, HTTP/2, or HTTP/3 endpoint** with fixed concurrency, constant arrival rates (uniform or Poisson), or multi-stage ramping profiles.
- **Measure true user latency** with side-by-side raw and Coordinated Omission (CO)-corrected percentiles (`p50` through `p99.999`) plus per-phase breakdowns (`DNS`, `TCP`, `TLS`, `Req Write`, `TTFB`, `Body Read`).
- **Auto-detect what you pass it** — point `celer` at a URL, a copied `curl` command, a YAML workflow, a `.hurl` suite, an OpenAPI 3.x spec, a Vegeta targets file, a Siege URL list, or a Lua 5.4 script.
- **Find your service's breaking point automatically** with `celer ramp --refine` and diagnose single-request bottlenecks with `celer ping`.
- **Observe tests live** in an interactive terminal UI (with live load scaling, bookmarks, snapshots, and cURL repro export), an offline browser Web UI, or a Prometheus `/metrics` endpoint.
- **Gate CI pipelines deterministically** with `--fail-if` SLO rules, JUnit XML/JSON/Markdown/HTML reports, automatic run history (`@last`, `@prev`, `@tag:<name>`), and statistical regression detection (`celer compare`).
- **Stay safe by default** with pre-socket host/CIDR allowlists, rate/concurrency/duration ceilings, `--dry-run` validation, and automatic redaction of auth headers and sensitive query parameters.
- **Scale horizontally** across multiple machines with `celer cluster`, or expose guardrail-bounded benchmarking tools to AI coding agents over MCP (`celer mcp`).

---

## Installation

### Prebuilt Linux Binaries

Prebuilt Linux release archives (`x86_64` and `aarch64`) are published on [GitHub Releases](https://github.com/not-lucky/celer/releases/latest) whenever a new version is released.

```bash
# Linux x86_64
curl -fsSLO https://github.com/not-lucky/celer/releases/latest/download/celer-linux-x86_64.tar.gz
tar -xzf celer-linux-x86_64.tar.gz
sudo install -m 0755 celer /usr/local/bin/celer

# Verify installation
celer --version
```

For Linux ARM64 (`aarch64`), download `celer-linux-aarch64.tar.gz` (or the versioned archive listed on the release page) and verify its checksum against `SHA256SUMS.txt`:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

### Build from Source

Requires Rust `1.85+`, `cmake`, and `pkg-config`. Every build includes all features (HTTP/1.1, HTTP/2, HTTP/3, Linux `io_uring`, and Lua 5.4 — no system `liblua` needed).

```bash
# Install directly from GitHub
cargo install --git https://github.com/not-lucky/celer celer-cli

# Or clone and build a release binary
git clone https://github.com/not-lucky/celer.git
cd celer
cargo build --release -p celer-cli
./target/release/celer --version
```

### Shell Completions

Generate tab-completion scripts for `bash`, `zsh`, `fish`, `powershell`, or `elvish`:

```bash
# Bash
celer completions bash > ~/.local/share/bash-completion/completions/celer

# Zsh (ensure ~/.zfunc is in your $fpath)
celer completions zsh > ~/.zfunc/_celer

# Fish
celer completions fish > ~/.config/fish/completions/celer.fish

# PowerShell
celer completions powershell > celer.ps1
```

---

## Quickstart

```bash
# 1. Check host OS limits, ephemeral ports, and system readiness
celer doctor

# 2. Start the built-in test target server in another terminal
celer server --listen 127.0.0.1:8080

# 3. Inspect single-request phase timings (DNS, TCP, TLS, TTFB, Body)
celer ping http://127.0.0.1:8080/?delay=5ms

# 4. Run a 10-second closed-loop test with 50 concurrent virtual users
celer -c 50 -z 10s http://127.0.0.1:8080/?size=128

# 5. Run a constant-rate open-loop test at 2,000 RPS and tag it as a baseline
celer --rate 2000 -z 10s --warmup 2s --tag baseline http://127.0.0.1:8080/?delay=2ms

# 6. Run again and statistically compare against the tagged baseline
celer --rate 2000 -z 10s --warmup 2s http://127.0.0.1:8080/?delay=2ms
celer compare @tag:baseline @last

# 7. Automatically discover max sustainable RPS before p99 > 50ms or error_rate > 1%
celer ramp --start 200 --step 200 --max-rps 5000 --refine \
  --fail-if "p99 > 50ms" --fail-if "error_rate > 1%" \
  http://127.0.0.1:8080/

# 8. Scaffold a starter celer.toml and example YAML / .hurl scenarios
celer init
```

---

## Core Concepts

### Load Models: Closed-Loop vs. Open-Loop vs. Staged

Celer supports four load models depending on what question you are answering:

| Model | How to Activate | Best For |
| --- | --- | --- |
| **Closed-Loop (Concurrency)** | `-c <N>` (default: `50`) | Measuring peak throughput of a fixed pool of concurrent clients/connections. Each virtual user waits for a response (plus optional `--think-time`) before sending the next request. |
| **Open-Loop (Arrival Rate)** | `-r <RPS>` or `-q <RPS>` | Realistic traffic simulation and SLO verification. Requests are scheduled at a fixed target arrival rate (`--arrival-dist uniform` or `poisson`) regardless of how slow the server gets, up to `--max-in-flight` (default `1000`). |
| **Staged Ramp** | `--stages "30s:100,1m:500,30s:0"` (or `stages:` in YAML) | Ramp-up, plateau, spike, and cool-down profiles with linear (or step, in YAML) rate transitions. |
| **Automated Capacity Ramp** | `celer ramp ...` | Finding the maximum sustainable RPS before your latency or error SLOs break. |

### Coordinated Omission (CO) Correction

In open-loop mode (`-r` / `-q`), if your server stalls for 500 ms while traffic should arrive every 1 ms, naive tools only record a single 500 ms sample and ignore the ~499 requests that were delayed waiting in line—dramatically under-reporting `p99`.

By default, Celer records **both** raw latency and **Coordinated Omission (CO)-corrected latency** side by side. You can toggle between them live in the TUI (`c` key), gate on either (`raw.p99` vs. `co.p99`), or disable CO correction with `--no-co-correction`.

### Warmup, Duration, Soak Mode & Graceful Shutdown

- **Warmup (`--warmup 5s`)**: Sends real traffic to warm caches, JITs, and connection pools before resetting metrics and starting the measured window.
- **Fixed Duration (`-z 30s`)**: Runs for the specified duration (default `10s` if `-n` is not set). Supports units like `500ms`, `30s`, `5m`, `2h`.
- **Fixed Request Count (`-n 10000`)**: Stops after executing exactly `N` requests (overrides the default `10s` duration unless `-z` is also set).
- **Indefinite Soak Mode (`-z 0` or `-z 0s`)**: Runs continuously until you press `Ctrl-C` or `q` in the TUI (blocked if a `max_duration` guardrail is active).
- **Drain Timeout (`--drain-timeout 2s`)**: When the timer expires or you press `Ctrl-C` once, Celer stops launching new requests and waits up to `--drain-timeout` for in-flight requests to finish cleanly. Requests cancelled on drain are excluded from latency histograms.
- **Double `Ctrl-C`**: Pressing `Ctrl-C` once initiates a graceful drain and still prints the final report (exit code `3`). Pressing `Ctrl-C` a second time terminates immediately.

### Protocols, Engines & Worker Models

| Option | Values | When to Use |
| --- | --- | --- |
| `--http2` | flag | Use HTTP/2 (`h2` over TLS via ALPN, or `h2c` prior knowledge over plaintext). Tune stream multiplexing with `--h2-streams <N>` (default `100`). |
| `--http3` | flag | Use HTTP/3 over QUIC/UDP. |
| `--engine` | `auto` (default), `lean`, `hyper`, `http3` | `auto` picks the fastest compatible engine automatically. Force `lean` for maximum HTTP/1.1 throughput, `hyper` for full-featured HTTP/1.1 & HTTP/2, or `http3` for QUIC. |
| `--worker-model` | `thread-per-core` (default), `multi-thread`, `io-uring` | `thread-per-core` pins workers to CPU cores for minimal contention. `io-uring` enables Linux `io_uring` (automatically falls back if blocked by container seccomp). |
| `--pipeline <N>` | integer (default `1`) | Send `N` pipelined HTTP/1.1 requests per connection before waiting for responses. |
| `--disable-keepalive` | flag | Open a new TCP (and TLS) connection for every request to benchmark connection setup overhead. |
| `--follow-redirects <N>` | integer (default `0`) | Follow HTTP `3xx` redirects up to `N` hops. Every `Location` target is re-validated against active guardrails before connecting. |
| `--decompress` | flag | Automatically send `Accept-Encoding: gzip` (if unset) and decompress gzip response bodies. |

---

## Running Load Tests (`celer` / `celer run`)

`run` is the default subcommand—passing a target directly (`celer https://...`) is identical to `celer run https://...`.

### Smart Input Auto-Detection

When you pass a single positional argument to `celer`, it automatically detects the input type:

- **HTTP/HTTPS URL** (`http://...`, `https://...`) -> Single-endpoint load test
- **Quoted `curl` command** (`"curl -X POST ..."`) -> Parses method, headers, body, auth, `-k`, `--http2`
- **`.yaml` / `.yml` file** -> Multi-step YAML workflow (or OpenAPI 3.x spec if it contains an `openapi:` field)
- **`.hurl` file** -> Chained Hurl scenario suite
- **OpenAPI `.json` file** -> Auto-synthesizes requests from OpenAPI 3.x paths
- **Access log / `.lua` file** -> Prompts you with the exact `celer replay` or `--lua` command to run

### Request Building Options

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `<TARGET>` | — | — | Target URL, quoted `curl` command, or scenario file (`.yaml`, `.yml`, `.hurl`, OpenAPI spec) |
| `--method <METHOD>` | `-m` | `GET` | HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, etc.) |
| `--header <K: V>` | `-H` | — | Custom request header (repeatable) |
| `--data <STRING>` | `-d` | — | Inline request body |
| `--data-file <PATH>` | `-D` | — | Read request body from a file |
| `--content-type <MIME>` | — | — | Shorthand for `Content-Type` header (e.g., `application/json`) |
| `--basic-auth <USER:PASS>` | — | — | Shorthand for `Authorization: Basic ...` |
| `--bearer <TOKEN>` | — | — | Shorthand for `Authorization: Bearer <TOKEN>` |
| `--curl <CMD>` | — | — | Explicitly import a `curl ...` command string |
| `--paste` | — | — | Read a `curl` command or URL from the system clipboard (or `$CELER_CLIPBOARD`) |
| `--targets <PATH>` | `-t` | — | Vegeta-format targets file (pass `-` to read from `stdin`) |
| `--urls <PATH>` | `-f` | — | Siege-style URL list file (one URL per line) |
| `--url-order <MODE>` | — | `random` | Iteration order for `--urls`: `random` or `sequential` |
| `--scenario <PATH>` | `-s` | — | Explicitly load a `.yaml`/`.yml` or `.hurl` scenario file |
| `--lua <PATH>` | — | — | Load a Lua 5.4 script (paired with a base target URL) |

### Load, Pacing & Timing Options

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--concurrency <N>` | `-c` | `50` | Concurrent virtual users (closed-loop mode) |
| `--rate <RPS>` | `-r`, `-q` | — | Target arrival rate in requests/sec (activates open-loop mode) |
| `--arrival-dist <DIST>` | — | `uniform` | Open-loop arrival distribution: `uniform` or `poisson` |
| `--max-in-flight <N>` | — | `1000` | Maximum concurrent in-flight requests in open-loop mode |
| `--duration <DUR>` | `-z` | `10s` | Test duration (e.g. `10s`, `2m`, or `0s` for indefinite soak mode) |
| `--requests <N>` | `-n` | — | Total number of requests to execute |
| `--stages <SPEC>` | — | — | Staged RPS profile, e.g. `"30s:100,1m:500,30s:0"` |
| `--warmup <DUR>` | — | `0s` | Unmeasured warmup duration before recording metrics |
| `--think-time <DUR>` | — | — | Fixed pause between requests per virtual user in closed-loop mode (e.g. `50ms`) |
| `--timeout <DUR>` | `-T` | `10s` | Per-request timeout |
| `--drain-timeout <DUR>` | — | `2s` | Grace period to complete in-flight requests on stop or `Ctrl-C` |
| `--threads <N>` | — | CPU cores | Override worker thread count |
| `--seed <U64>` | — | random | Deterministic PRNG seed for reproducible Poisson arrivals |
| `--no-phase-timings` | — | `false` | Skip intermediate per-phase timestamps for peak micro-benchmark RPS |
| `--no-co-correction` | — | `false` | Disable Coordinated Omission correction in open-loop mode |

### Protocol, TLS, DNS & Network Options

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--engine <ENGINE>` | — | `auto` | Transport engine: `auto`, `lean`, `hyper`, or `http3` |
| `--worker-model <MODEL>` | — | `thread-per-core` | Threading model: `thread-per-core`, `multi-thread`, or `io-uring` |
| `--http2` | — | `false` | Enable HTTP/2 (`h2` over TLS / `h2c` over plaintext) |
| `--http3` | — | `false` | Enable HTTP/3 (QUIC) |
| `--disable-keepalive` | — | `false` | Disable HTTP keep-alive connection reuse |
| `--pipeline <N>` | — | `1` | HTTP/1.1 pipelining depth per connection |
| `--h2-streams <N>` | — | `100` | Maximum concurrent HTTP/2 streams per TCP connection |
| `--follow-redirects <N>` | — | `0` | Follow HTTP redirects up to `N` hops |
| `--decompress` | — | `false` | Decompress gzip response bodies (adds `Accept-Encoding: gzip` if unset) |
| `--insecure` | `-k` | `false` | Skip TLS certificate verification (for self-signed certs) |
| `--cacert <PATH>` | — | — | Custom PEM CA certificate bundle for TLS/HTTP3 verification |
| `--sni <HOST>` | — | — | Override TLS Server Name Indication (SNI) hostname |
| `--no-tls-resumption` | — | `false` | Disable TLS 1.3 session ticket resumption |
| `--dns-cache <MODE>` | — | `ttl` | DNS caching: `ttl` (respect TTLs) or `off` (resolve every connection) |
| `--dns-server <IP[:PORT]>` | — | system | Use a custom DNS resolver |
| `--connect-to <SPEC>` | — | — | Route `HOST:PORT:TARGET_HOST:TARGET_PORT` (supports bracketed IPv6; repeatable) |
| `--local-addr <IP>` | — | — | Bind outbound sockets to specific local IP(s) round-robin (repeatable) |
| `--ipv4` | — | `false` | Force IPv4 DNS resolution only |
| `--ipv6` | — | `false` | Force IPv6 DNS resolution only |

### Output, History & Guardrail Options

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--config <PATH>` | — | auto | Explicit path to `celer.toml` |
| `--profile <NAME>` | `-P` | — | Apply a named profile from `celer.toml` |
| `--no-tui` | — | `false` | Disable the interactive terminal UI even on a TTY |
| `--json` | — | `false` | Print versioned JSON report (`schema_version: 1`) to `stdout` |
| `--format <FMT>` | — | `text` | Stdout report format: `text`, `json`, `csv`, `markdown`, `junit`, `html` |
| `--out-json <PATH>` | — | — | Also write JSON report to file |
| `--out-html <PATH>` | — | — | Also write self-contained offline HTML5 report to file |
| `--out-csv <PATH>` | — | — | Also write CSV report to file |
| `--out-junit <PATH>` | — | — | Also write JUnit XML report to file |
| `--metrics <ADDR>` | — | — | Expose live Prometheus `/metrics` endpoint (e.g. `127.0.0.1:9100`) |
| `--web-ui <ADDR>` | — | — | Serve embedded offline live Web UI (e.g. `127.0.0.1:9090`) |
| `--web-ui-control` | — | `false` | Enable live RPS/concurrency scaling controls in the Web UI |
| `--tag <NAME>` | — | — | Tag this run in local history (`@tag:<NAME>`) |
| `--no-history` | — | `false` | Skip saving this run to `~/.celer/history/` (env: `CELER_NO_HISTORY`) |
| `--fail-if <EXPR>` | — | — | SLO failure gate (repeatable; exits `4` on failure) |
| `--fail-on-saturation` | — | `false` | Exit `1` if client-side load generator saturation is detected |
| `--allow-host <PAT>` | — | — | Pre-socket host, wildcard (`*.example.com`), IP, or CIDR allowlist (repeatable) |
| `--max-rate <RPS>` | — | — | Guardrail ceiling on target RPS |
| `--max-concurrency <N>` | — | — | Guardrail ceiling on concurrency / max-in-flight |
| `--max-requests <N>` | — | — | Guardrail ceiling on total requests |
| `--max-duration <DUR>` | — | — | Guardrail ceiling on warmup + test duration |
| `--override-guardrails` | — | `false` | Allow CLI flags to widen guardrails defined in `celer.toml` |
| `--dry-run` | — | `false` | Validate config, DNS, engine selection, and guardrails without sending traffic |
| `--show-secrets` | — | `false` | Disable automatic redaction of auth headers and sensitive query parameters |

---

## Multi-Step Scenarios, Feeders & Scripting

### YAML Workflows

YAML workflows let you chain dependent requests, feed test data from files, weight multiple user journeys, extract values from responses, assert correctness, and define staged traffic ramps.

```yaml
name: "E-Commerce Checkout"
base_url: "https://api.staging.internal"

# Load test data from CSV, JSONL, or plain-line files (single `feed:` or list `feeders:`)
feeders:
  - name: "user"
    file: "./data/users.csv"        # Relative paths resolve from the YAML file's directory
    strategy: "round_robin"         # round_robin | random | unique

# Optional staged RPS profile (applied automatically if CLI doesn't override with -r)
stages:
  - duration: "30s"
    target_rps: 200
    interpolation: "linear"         # linear | step
  - duration: "2m"
    target_rps: 1000
    interpolation: "step"
  - duration: "30s"
    target_rps: 0
    interpolation: "linear"

# Define either top-level `steps:` OR weighted `scenarios:`
scenarios:
  - name: "browse_and_buy"
    weight: 0.7
    steps:
      - name: "login"
        method: POST
        path: "/v1/auth/login"      # Or full `url: "https://..."`
        json:                       # Auto-sets Content-Type: application/json
          email: "{{ user.email }}"
          password: "{{ user.password }}"
          trace_id: "{{ uuid }}"
        capture:
          token: "jsonpath:$.access_token"
          session_cookie: "header:Set-Cookie"
        assert:
          - "status == 200"
          - "duration < 250ms"
          - 'jsonpath "$.access_token" exists'

      - name: "create_order"
        method: POST
        path: "/v1/orders"
        headers:
          Authorization: "Bearer {{ token }}"
          X-Request-Time: "{{ timestamp_ms }}"
        json:
          sku: "WIDGET-{{ rand_int }}"
          qty: 1
        think_time: "50ms"
        assert:
          - "status in 200..299"
          - 'body contains "order_id"'

  - name: "health_check"
    weight: 0.3
    steps:
      - name: "ping"
        method: GET
        path: "/health"
        assert:
          - "status == 200"
```

Run it directly:

```bash
celer ./checkout.yaml
# Override concurrency/duration from CLI:
celer ./checkout.yaml -c 20 -z 1m --fail-if "assertion_failures > 0"
```

### Template Placeholders & Built-in Generators

Use `{{ ... }}` inside URLs, paths, headers, `body`, or `json` payloads in both YAML and `.hurl` scenarios:

| Placeholder | Aliases | Output |
| --- | --- | --- |
| `{{ uuid }}` | `{{ uuidv4 }}`, `{{ uuid_v4 }}` | Random lowercase hyphenated UUID v4 |
| `{{ rand_int }}` | `{{ random_int }}`, `{{ randint }}` | Random integer in `0..999999` |
| `{{ timestamp_ms }}` | `{{ now_ms }}`, `{{ timestamp }}` | Current Unix epoch time in milliseconds |
| `{{ <var> }}` | — | Value captured from an earlier step (`capture:` / `[Captures]`) |
| `{{ <feeder>.<col> }}` | — | Column from a CSV or JSONL feeder (e.g. `{{ user.email }}`) |

### Data Feeders (CSV, JSONL, Plain Lines)

Feeders stream large datasets (millions of rows) with minimal memory overhead. Format is auto-detected by file extension:

- **`.csv`**: First row defines column names; accessed as `{{ <feeder_name>.<column> }}`.
- **`.jsonl` / `.ndjson`**: Each line is a JSON object; top-level keys are accessed as `{{ <feeder_name>.<key> }}`.
- **Other extensions (e.g. `.txt`)**: Plain lines; each line is accessed via the feeder name.

Supported strategies:
- `round_robin` (default; aliases: `round-robin`, `sequential`): Cycles through rows in order across all workers.
- `random`: Picks a random row on each iteration.
- `unique`: Hands each row out at most once.

### Response Captures

Extract values from one step's response to reuse in later steps:

| Syntax | Example | Behavior |
| --- | --- | --- |
| `jsonpath:<expr>` (or bare `$.path`) | `token: "jsonpath:$.data.items[0].id"` | Extracts a value from a JSON response body |
| `header:<Name>` | `etag: "header:ETag"` | Case-insensitive response header lookup |
| `regex:<pattern>` | `csrf: "regex:name=\"csrf\" value=\"([^\"]+)\""` | Extracts first capture group (or full match if no group) from UTF-8 body |
| `xpath:<expr>` | `title: "xpath://title/text()"` | Extracts matching XML/HTML element text |

### Response Assertions

Failed assertions increment `assertion_failures` (which you can gate on with `--fail-if "assertion_failures > 0"`):

| Expression | Example |
| --- | --- |
| `status == <code >` | `status == 200` |
| `status != <code>` | `status != 500` |
| `status in <lo>..<hi>` | `status in 200..299` |
| `duration < <dur>` | `duration < 150ms` (or `duration < 150` in ms) |
| `duration <= <dur>` | `duration <= 250ms` |
| `header["<Name>"] == "<val>"` | `header["X-Cache"] == "HIT"` (or `header "X-Cache" == "HIT"`) |
| `jsonpath "<expr>" == <val>` | `jsonpath "$.status" == "ok"` or `jsonpath("$.ok") == true` |
| `jsonpath "<expr>" exists` | `jsonpath "$.id" exists` |
| `body contains "<text>"` | `body contains "success"` |
| `body matches "<regex>"` | `body matches "order-[0-9]+"` |

### Hurl Suites (`.hurl`)

Write plain-text chained HTTP specs in `.hurl` format:

```hurl
POST https://api.staging.internal/auth/login
Content-Type: application/json
{"email": "bench@example.com", "trace": "{{ uuid }}"}
HTTP 200
[Captures]
token: jsonpath "$.access_token"
[Asserts]
duration < 150
jsonpath "$.status" == "ok"

GET https://api.staging.internal/v1/profile
Authorization: Bearer {{ token }}
HTTP 200
```

Run directly:

```bash
celer ./auth_flow.hurl -c 10 -z 30s
```

### Importing `curl` Commands & Clipboard

Pass a copied `curl` command directly (from browser DevTools "Copy as cURL" or API docs):

```bash
# Via positional argument or --curl
celer --curl 'curl -X POST https://api.example.com/items -H "Content-Type: application/json" -d "{\"sku\":\"A1\"}"' -c 20 -z 15s

# Directly from your system clipboard
celer --paste -c 20 -z 15s

# Headless/CI override for --paste
CELER_CLIPBOARD='curl -k https://localhost:8443/health' celer --paste -n 100
```

Flags like `-X`, `-H`, `-d`, `-u`, `-k`/`--insecure`, and `--http2` in the `curl` command are automatically translated.

### Vegeta Targets & Siege URL Lists

**Vegeta targets (`-t` / `--targets`)** — blocks separated by blank lines, supporting headers and `@body_file`:

```text
GET https://api.example.com/v1/users
Authorization: Bearer my-token

POST https://api.example.com/v1/events
Content-Type: application/json
@./payload.json
```

```bash
celer -t targets.txt -r 1000 -z 30s
# Or pipe dynamically generated targets via stdin:
./gen-targets.sh | celer -t - -r 500 -z 20s
```

**Siege URL list (`-f` / `--urls`)** — one URL per line (`#` comments ignored):

```bash
celer -f urls.txt --url-order random -c 32 -z 30s
celer -f urls.txt --url-order sequential -n 5000
```

### Lua 5.4 Scripting (`--lua`)

Write dynamic request generation and response hooks using `wrk`-compatible Lua 5.4 callbacks. Each worker thread runs its own isolated Lua state.

```lua
-- dynamic.lua
local worker = 0
local counter = 0

function setup(worker_id)
  worker = worker_id
end

function request()
  counter = counter + 1
  -- Return a path string for a simple GET, or a table for full control:
  return {
    method = "POST",
    path = "/v1/events?worker=" .. worker .. "&seq=" .. counter,
    headers = {
      ["Content-Type"] = "application/json",
      ["X-Worker"] = tostring(worker),
    },
    body = '{"seq":' .. counter .. '}'
  }
end

function response(status, headers, body)
  -- Optional per-response inspection
end

function done(summary)
  -- Optional end-of-run hook
end
```

Run with `--lua` and a base target URL:

```bash
celer --lua ./dynamic.lua http://127.0.0.1:8080 -c 16 -z 10s
```

---

## Specialized Commands

### Composable Streaming (`attack`, `report`, `plot`)

Like Vegeta, Celer supports Unix-style composable pipelines: stream raw per-request samples with `celer attack`, then aggregate or visualize them later with `celer report` and `celer plot`.

```bash
# Stream compact binary samples to a file, then generate multiple reports offline
celer attack -r 1000 -z 30s http://127.0.0.1:8080/ -o run.celer

celer report -i run.celer --format text
celer report -i run.celer --format json --out-junit results.xml --fail-if "p99 > 50ms"
celer plot -i run.celer -o report.html

# Or pipe directly in one command
celer attack -r 500 -z 10s http://127.0.0.1:8080/ | celer report --format markdown

# Stream human-readable NDJSON samples for jq / custom tooling
celer attack --output-encoding ndjson -n 100 http://127.0.0.1:8080/ | jq '.status_code'
```

`celer plot` accepts either a sample stream (`bin` or `ndjson`) **or** an existing Celer JSON report file:

```bash
celer plot -i report.json -o report.html
```

### Automated Capacity Discovery (`celer ramp`)

Automatically step up request rate until an SLO gate fails, then optionally run a binary search (`--refine`) between the last passing step and first failing step to pinpoint your service's maximum sustainable RPS (~5% accuracy).

```bash
# Linear ramp: 100 -> 200 -> 300 ... up to 5000 RPS, then binary-search refine
celer ramp https://api.staging.internal/search \
  --start 100 \
  --step 100 \
  --step-duration 15s \
  --max-rps 5000 \
  --refine \
  --fail-if "p99 > 200ms" \
  --fail-if "error_rate > 1%"

# Exponential ramp (doubles each step: 50 -> 100 -> 200 -> 400 -> ...)
celer ramp http://127.0.0.1:8080/ --start 50 --factor 2.0 --max-rps 10000 --refine --json
```

Default stop thresholds if `--fail-if` is omitted: `error_rate > 1%` and `p99 > 500ms`.

| Flag | Default | Description |
| --- | --- | --- |
| `--start <RPS>` | `50` | Starting arrival rate |
| `--step <RPS>` | `50` | Linear RPS increment per step |
| `--factor <MULT>` | — | Exponential multiplier per step (overrides `--step`) |
| `--step-duration <DUR>` | `10s` | Duration of each step |
| `--max-rps <RPS>` | `10000` | Maximum RPS ceiling |
| `--refine` | `false` | Binary-search between last passing and first failing RPS |
| `--fail-if <EXPR>` | `error_rate > 1%`, `p99 > 500ms` | SLO stop condition (repeatable) |
| `--allow-host <PAT>` | — | Host/CIDR allowlist (repeatable) |
| `--max-rate <RPS>` | — | Guardrail ceiling on RPS |
| `--json` | `false` | Output JSON report to `stdout` |

### Access Log Replay (`celer replay`)

Replay real production traffic captured in **Nginx Combined**, **Apache Common/Combined**, or **JSON** access logs against a staging or test environment at real-time (`1.0x`) or accelerated (`Nx`) speed.

```bash
# Replay at 2x speed, GET requests only, with 8 concurrent workers
celer replay ./access.log \
  --base-url http://127.0.0.1:8080 \
  --speed 2.0 \
  --filter-method GET \
  -c 8 \
  --out-json replay-report.json
```

| Flag | Default | Description |
| --- | --- | --- |
| `<LOG_FILE>` | required | Path to Nginx, Apache, or JSON access log |
| `--base-url <URL>` | required | Target base URL to replay logged paths against |
| `--speed <MULT>` | `1.0` | Speed multiplier (`2.0` = 2x faster, `0.5` = half speed) |
| `--filter-method <METHOD>` | all | Replay only entries matching this HTTP method |
| `-c, --concurrency <N>` | `4` | Concurrent virtual users |
| `--allow-host <PAT>` | — | Host/CIDR allowlist (repeatable) |
| `--json` / `--out-json <PATH>` | — | Emit/save JSON report |

### OpenAPI 3.x Load Testing (`celer openapi`)

Automatically generate and execute schema-valid requests across every endpoint in an OpenAPI 3.x YAML or JSON specification.

```bash
celer openapi ./openapi.yaml \
  --base-url https://api.staging.internal \
  --methods GET,POST \
  --override-file ./overrides.yaml \
  -c 10 -z 30s \
  --out-json openapi-report.json
```

Optional `--override-file` YAML format for injecting auth headers and custom operation payloads:

```yaml
headers:
  Authorization: "Bearer staging-token"
operations:
  "POST /v1/orders":
    sku: "WIDGET-42"
    qty: 2
```

| Flag | Default | Description |
| --- | --- | --- |
| `<SPEC_FILE>` | required | OpenAPI 3.x YAML or JSON file |
| `--base-url <URL>` | from `servers[0]` | Override server base URL |
| `--methods <CSV>` | all | Comma-separated HTTP methods to include (e.g. `GET,POST`) |
| `--override-file <PATH>` | — | YAML file for global headers and per-operation request bodies |
| `-c, --concurrency <N>` | `4` | Concurrent virtual users |
| `-n, --requests <N>` | — | Total scenario iterations |
| `-z, --duration <DUR>` | `5s` (if `-n` unset) | Test duration |
| `--allow-host <PAT>` | — | Host/CIDR allowlist (repeatable) |
| `--json` / `--out-json <PATH>` | — | Emit/save JSON report |

### Phase-Timing Diagnostic Probe (`celer ping`)

Send 1 RPS diagnostic probes (fresh connection per probe) and print a phase-timing waterfall (`DNS`, `TCP`, `TLS`, `Req Write`, `TTFB`, `Body Read`) with an automated bottleneck diagnosis.

```bash
celer ping https://api.example.com/health -n 5 --http2
celer ping https://localhost:8443/ -k -H "X-Trace: 1" --json
```

| Flag | Default | Description |
| --- | --- | --- |
| `-n, --count <N>` | `5` | Number of probes to send |
| `-m, --method <METHOD>` | `GET` | HTTP method |
| `-H, --header <K: V>` | — | Custom header (repeatable) |
| `--http2` | `false` | Probe using HTTP/2 |
| `-k, --insecure` | `false` | Skip TLS certificate verification |
| `-T, --timeout <DUR>` | `5s` | Per-probe timeout |
| `--json` | `false` | Output JSON report |

### Embedded Test Target Server (`celer server`)

Spin up a local HTTP/1.1, HTTP/2, or HTTP/3 test target server for benchmarking, simulating slow backends, or injecting faults.

```bash
# Plaintext HTTP/1.1 + h2c on port 8080
celer server --listen 127.0.0.1:8080

# HTTPS (HTTP/1.1 + HTTP/2) + HTTP/3 (QUIC)
celer server --listen 127.0.0.1:8443 --tls-cert cert.pem --tls-key key.pem --http3
```

**Server CLI Flags:**

| Flag | Default | Description |
| --- | --- | --- |
| `--listen <ADDR>` | `127.0.0.1:8080` | Bind address |
| `--max-response-bytes <N>` | `16777216` (16 MiB) | Maximum body size allowed by `?size=N` |
| `--so-reuseport` | `false` | Enable `SO_REUSEPORT` on the listener socket |
| `--http2` / `--no-http2` | `--http2` enabled | Enable or disable HTTP/2 alongside HTTP/1.1 |
| `--tls-cert <PATH>` | — | PEM certificate for HTTPS |
| `--tls-key <PATH>` | — | PEM private key for HTTPS |
| `--http3` | `false` | Enable HTTP/3 (QUIC) UDP listener (requires `--tls-cert` & `--tls-key`) |

**Dynamic Behavior via Query Parameters:**

Every request to `celer server` can control response behavior via query parameters (combinable):

| Parameter | Example | Behavior |
| --- | --- | --- |
| `size=<bytes>` | `/?size=4096` | Respond with a body of `N` bytes (capped at `--max-response-bytes`) |
| `delay=<dur>[:<jitter>]` | `/?delay=20ms:5ms` | Sleep for `base` + random uniform jitter (`0..jitter`) before responding |
| `status=<code>[:<prob>]` | `/?status=503:0.05` | Return HTTP `code` with probability `prob` (`0.0`–`1.0`, default `1.0`); repeatable |
| `header=<Name:Value>` | `/?header=X-Cache:HIT` | Inject a custom response header; repeatable |
| `echo=1` (or `true`) | `/?echo=1` | Return JSON echoing the request's method, path, headers, and body |

### System Readiness Audit (`celer doctor`)

Check whether your machine is tuned for high-throughput load generation (file descriptor `ulimit`, ephemeral port range, TCP settings, Linux `io_uring` availability, CPU/clock readiness, and `~/.celer` home status):

```bash
celer doctor
celer doctor --json   # Machine-readable pre-flight check for CI
```

### Project Scaffolding (`celer init`)

Generate a ready-to-use `./celer.toml`, `./scenarios/example.yaml`, and `./scenarios/example.hurl`:

```bash
celer init
celer init --non-interactive --dir ./load-tests --force
```

### JSON Report Schema (`celer schema`)

Export the Draft 2020-12 JSON Schema for Celer's `schema_version: 1` JSON reports (useful for validating reports or generating typed consumers in CI):

```bash
celer schema > celer-report.schema.json
```

---

## Live Observability

### Interactive Terminal Dashboard (TUI)

When running `celer` in an interactive terminal (unless `--no-tui`, `--json`, or `--format` is passed), Celer launches a live dashboard with four tabs:

1. **Time Series** — Live RPS and latency (`p50` / `p95` / `p99`) sparklines with bookmarks
2. **Heatmap & Histogram** — Live time-by-latency density heatmap and distribution buckets
3. **Status & Phases** — HTTP status code breakdown, transport errors, and per-phase timing bars
4. **Request Inspector** — Live sampled requests/responses with one-key cURL repro export

**Keyboard Shortcuts:**

| Key | Action |
| --- | --- |
| `1` `2` `3` `4` | Jump directly to tab 1–4 |
| `Tab` / `l` / `Right` | Next tab |
| `Shift+Tab` / `h` / `Left` | Previous tab |
| `[` / `]` | Decrease / increase live load by 10% (RPS or concurrency, clamped by guardrails) |
| `m` | Drop a labeled timestamp bookmark (`Enter` to save, `Esc` to cancel) |
| `s` | Save a mid-run JSON snapshot to `~/.celer/snapshots/` |
| `c` | Toggle latency display between CO-corrected and raw |
| `p` | Freeze / unfreeze the Request Inspector (traffic continues uninterrupted) |
| `j` / `k` or `Down` / `Up` | Navigate sampled requests in the Inspector |
| `e` | Export the selected sampled request as a secret-redacted `curl` script in `~/.celer/snapshots/` |
| `+` / `=` / `-` | Zoom time-series window in / out |
| `q` or `Ctrl-C` | Gracefully drain and finish the run |

### Live Browser Web UI (`--web-ui`)

Serve a self-contained, offline browser dashboard over WebSockets during any run:

```bash
# Read-only live dashboard at http://127.0.0.1:9090
celer --rate 1000 -z 5m --web-ui 127.0.0.1:9090 http://127.0.0.1:8080/

# Enable interactive live RPS / concurrency scaling controls in the browser
celer --rate 1000 -z 5m --web-ui 127.0.0.1:9090 --web-ui-control http://127.0.0.1:8080/
```

### Prometheus Metrics Exporter (`--metrics`)

Expose a live Prometheus scrape endpoint at `http://<ADDR>/metrics` during any run:

```bash
celer --rate 2000 -z 10m --metrics 127.0.0.1:9100 http://127.0.0.1:8080/
```

**Exported Metrics:**

| Metric | Type | Description |
| --- | --- | --- |
| `celer_requests_total` | counter | Total completed HTTP requests |
| `celer_errors_total` | counter | Total failed HTTP requests |
| `celer_rps_current` | gauge | Current interval requests per second |
| `celer_latency_ms{quantile="0.5\|0.95\|0.99"}` | gauge | Observed latency quantiles in milliseconds |
| `celer_active_connections` | gauge | Active outbound connections |
| `celer_generator_saturated` | gauge | `1` if client generator saturation is detected, `0` otherwise |

---

## Reports, Run History & Statistical Comparison

### Output Formats & Exporting Multiple Files

Choose stdout output with `--format <text|json|csv|markdown|junit|html>` (or shorthand `--json`), and simultaneously write additional files in the same run:

```bash
celer -r 1000 -z 30s http://127.0.0.1:8080/ \
  --no-tui \
  --out-json report.json \
  --out-html report.html \
  --out-csv report.csv \
  --out-junit junit.xml
```

- **`text`**: Human-readable terminal summary with latency table, phase timings, status codes, errors, threshold verdicts, and bottleneck hints.
- **`json`**: Versioned (`schema_version: 1`) machine-readable report suitable for archiving, scripting, and `celer compare`.
- **`html`**: Single-file, 100% offline HTML5 report with interactive charts (safe to share or attach as a CI artifact).
- **`markdown`**: Clean summary table ideal for GitHub Pull Request comments.
- **`junit`**: JUnit XML mapping each `--fail-if` rule to a test case for CI test-result dashboards.
- **`csv`**: Tabular summary export for spreadsheets.

### Local Run History (`celer history`)

Every `celer run` is automatically saved (with secrets redacted) to `~/.celer/history/` unless you pass `--no-history` (or set `CELER_NO_HISTORY=1`).

Reference runs anywhere with intuitive aliases:
- `@last` — Most recent run
- `@prev` — Second most recent run
- `@<N>` — `N`-th most recent run (e.g. `@3`)
- `@tag:<name>` — Named tagged baseline (e.g. `@tag:v2.1`)
- `#<id>` — Exact numeric run ID (e.g. `#42`)

```bash
# List saved runs (newest first)
celer history list
celer history list --json

# Tag a run (tagged baselines are never auto-pruned)
celer history tag @last release-1.4

# Inspect a saved run
celer history show @tag:release-1.4
celer history show @prev --json

# Prune old untagged runs (default: keep 20 most recent untagged runs)
celer history prune --keep 25
```

### Statistical Diff & Regression Gating (`celer compare`)

Compare any two JSON report files or history aliases using statistical significance testing (Welch's t-test, Mann–Whitney U, and bootstrap confidence intervals) to separate real performance regressions from run-to-run noise.

```bash
# Compare the last two runs
celer compare @prev @last

# Compare current run against a tagged baseline, formatted for a GitHub PR comment
celer compare @tag:main @last --format markdown --threshold 5% --confidence 0.95

# Compare two JSON files and only gate on p99 and error_rate
celer compare baseline.json candidate.json --metrics p99,error_rate --threshold 10%
```

Exits with code **`4`** if any gated metric regresses beyond `--threshold` with statistical significance at `--confidence`.

| Flag | Default | Description |
| --- | --- | --- |
| `<BASELINE>` | required | JSON report path or history alias (`@prev`, `@tag:<name>`, `#<id>`) |
| `<CANDIDATE>` | required | JSON report path or history alias (`@last`, path, etc.) |
| `--threshold <PCT>` | `5%` | Minimum relative delta required to flag a regression (`5%` or `5`) |
| `--confidence <FLOAT>` | `0.95` | Statistical confidence level (`0.95` => `alpha = 0.05`) |
| `--metrics <CSV>` | `rps,p95,p99,error_rate` | Comma-separated metrics that trigger exit code `4` on regression |
| `--format <FMT>` | `text` | Output format: `text`, `markdown`, or `json` |

---

## Configuration (`celer.toml`) & Named Profiles

Celer automatically loads configuration in this order:
1. `--config <PATH>` (if explicitly passed)
2. `./celer.toml` (in the current working directory)
3. `~/.celer/celer.toml` (global user config, respecting `$CELER_HOME`)

CLI flags override `[defaults]` and `[profiles.<name>]`, **except** `[guardrails]` which can only be tightened unless `--override-guardrails` is passed.

```toml
# celer.toml
[guardrails]
allow_hosts = ["localhost", "127.0.0.1", "::1", "*.staging.internal", "10.0.0.0/8"]
max_rate = 50000
max_concurrency = 2000
max_requests = 1000000
max_duration = "10m"

[defaults]
warmup = "2s"
timeout = "10s"
drain_timeout = "2s"
http2 = false
co_correction = true
engine = "auto"                # auto | lean | hyper | http3
worker_model = "thread-per-core" # thread-per-core | multi-thread | io-uring

[thresholds]
fail_if = ["p99 > 250ms", "error_rate > 1%"]

[profiles.smoke]
concurrency = 10
duration = "10s"
warmup = "1s"

[profiles.stress]
rate = 25000
duration = "1m"
warmup = "5s"
engine = "lean"
http2 = false
pipeline = 1

[profiles.soak]
rate = 5000
duration = "0s"
```

Activate a profile with `-P` / `--profile`:

```bash
celer -P smoke http://localhost:8080/health
celer -P stress http://localhost:8080/api/v1/items
```

---

## Safety Guardrails, SLO Gates & Secret Redaction

### Pre-Socket Guardrails & `--dry-run`

Guardrails are validated **before any socket is opened** (and re-checked after DNS resolution and on every HTTP redirect hop). Violations exit immediately with code `2`.

- **Host Allowlisting (`--allow-host` / `guardrails.allow_hosts`)**: Supports exact hostnames (`localhost`), wildcard subdomains (`*.staging.internal`), IPv4/IPv6 literals (`127.0.0.1`, `::1`), and CIDR blocks (`10.0.0.0/8`, `192.168.1.0/24`).
- **Ceilings**: `--max-rate`, `--max-concurrency`, `--max-requests`, `--max-duration` (checked against `warmup + duration`; also blocks indefinite `-z 0` soak mode).
- **Tightening Rule**: Combining `celer.toml` guardrails and CLI guardrail flags always takes the **stricter** limit (and intersects allowlists, failing closed if disjoint). Pass `--override-guardrails` only when you explicitly intend to widen `celer.toml` guardrails from the CLI.
- **Zero-Traffic Validation (`--dry-run`)**: Verify your scenario, config, engine selection, DNS, and guardrails without sending a single request:

```bash
celer --dry-run -P stress ./checkout.yaml
```

### SLO Failure Gates (`--fail-if`)

Pass one or more `--fail-if "<metric> <op> <value>"` expressions (or configure `[thresholds] fail_if` in `celer.toml`). If any rule triggers, Celer exits with code **`4`**.

- **Operators**: `>`, `>=`, `<`, `<=`, `==`, `!=`
- **Units**:
  - Latency values accept `ns`, `us`, `µs`, `ms`, `s`, `m`, `h` (or bare milliseconds)
  - Rates/ratios accept percentages like `1%` (converted to `0.01`) or decimals like `0.01`

**Supported Metrics:**

| Category | Metrics |
| --- | --- |
| **Latency** | `min`, `mean`, `stddev`, `p50`, `p75`, `p90`, `p95`, `p99`, `p99.9`, `p99.99`, `p99.999`, `max` |
| **Raw vs. CO Latency** | `raw.p99`, `co.p99` |
| **Throughput** | `rps` |
| **Errors & Status** | `error_rate`, `errors`, `status_2xx_rate`, `status_5xx`, `assertion_failures` |

Examples:

```bash
celer -r 2000 -z 30s https://api.staging.internal/orders \
  --fail-if "co.p99 > 200ms" \
  --fail-if "error_rate > 0.5%" \
  --fail-if "status_5xx > 0" \
  --fail-if "rps < 1800"
```

### Generator Saturation Detection

If the machine running `celer` cannot keep up with the requested load (e.g., CPU exhaustion or pacing lag), Celer flags `generator_saturated` in reports and the TUI/Prometheus output. Pass `--fail-on-saturation` to fail the run with exit code **`1`** rather than trusting skewed numbers.

### Automatic Secret Redaction

By default, Celer replaces sensitive values with `[REDACTED]` across terminal output, JSON/HTML/Markdown/CSV/JUnit reports, saved history, TUI Inspector, and exported `curl` scripts:

- **Redacted headers**: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`
- **Redacted URL components**: Embedded `user:pass@` credentials and query parameters named `token`, `api_key`, `secret`, `password`, or `sig`

Pass `--show-secrets` if you explicitly need unredacted output for local debugging.

---

## Distributed Load Testing (`celer cluster`)

When a single machine is not enough, run one **coordinator** and `N` **worker** nodes. The coordinator partitions load across workers, starts them synchronously, and merges their results into one lossless report (with accurate combined percentiles).

**1. Start worker nodes (on each load-generator machine):**

```bash
export CELER_CLUSTER_TOKEN="my-shared-secret"

celer cluster worker \
  --coordinator 10.0.1.10:7777 \
  --worker-id worker-1 \
  --allow-host "*.staging.internal"
```

*(Worker-side `--allow-host` can never be widened by the coordinator.)*

**2. Start the coordinator (waits for `--workers N` nodes to join, then runs the test):**

```bash
export CELER_CLUSTER_TOKEN="my-shared-secret"

celer cluster run https://api.staging.internal/v1/items \
  --listen 0.0.0.0:7777 \
  --workers 3 \
  --rate 30000 \
  --duration 1m \
  --partition core-weighted \
  --on-worker-loss abort \
  --out-json cluster-report.json \
  --out-html cluster-report.html
```

**Coordinator Options (`celer cluster run`):** Accepts all `celer run` flags plus:

| Flag | Default | Description |
| --- | --- | --- |
| `--listen <ADDR>` | `0.0.0.0:7777` | Control-plane bind address |
| `--workers <N>` | `1` | Number of workers to wait for before starting |
| `--token <SECRET>` | `$CELER_CLUSTER_TOKEN` | Shared authentication token |
| `--partition <MODE>` | `core-weighted` | Load split strategy: `core-weighted` or `equal` |
| `--on-worker-loss <POLICY>` | `abort` | Mid-run disconnect policy: `abort` or `continue` |
| `--wait-timeout <DUR>` | `60s` | Max time to wait for all workers to register |

**Worker Options (`celer cluster worker`):**

| Flag | Default | Description |
| --- | --- | --- |
| `--coordinator <ADDR>` | required | Coordinator `host:port` |
| `--worker-id <ID>` | hostname + pid | Unique worker identifier |
| `--token <SECRET>` | `$CELER_CLUSTER_TOKEN` | Shared authentication token matching coordinator |
| `--threads <N>` | CPU cores | Override local worker thread count |
| `--allow-host <PAT>` | — | Local host/CIDR allowlist enforced by the worker (repeatable) |

---

## AI Agent Integration via MCP (`celer mcp`)

Celer includes a built-in **Model Context Protocol (MCP)** server over `stdio`, allowing AI coding agents (Claude Desktop, Cursor, VS Code Copilot, etc.) to diagnose latency, run bounded load tests, discover capacity, and compare regressions safely.

**Safety by Default:**
- Guardrails are locked at startup and **cannot be overridden by tool calls**.
- Default allowlist is loopback-only: `localhost`, `127.0.0.1`, `::1`.
- Default ceilings: `max_rate = 2000`, `max_concurrency = 100`, `max_duration = 60s`.
- Only one benchmark can run at a time (concurrent calls are rejected).
- Secrets are always redacted, and file paths are confined to the current working directory.

**Starting the MCP server:**

```bash
celer mcp \
  --allow-host localhost,127.0.0.1,::1,*.staging.internal \
  --max-rate 5000 \
  --max-concurrency 200 \
  --max-duration 60s
```

**Example MCP Client Configuration (e.g. Claude Desktop / Cursor):**

```json
{
  "mcpServers": {
    "celer": {
      "command": "celer",
      "args": [
        "mcp",
        "--allow-host", "localhost,127.0.0.1,::1",
        "--max-rate", "2000",
        "--max-concurrency", "100",
        "--max-duration", "30s"
      ]
    }
  }
}
```

**Exposed MCP Tools:**

| Tool | Description |
| --- | --- |
| `celer_dry_run` | Validate a benchmark plan, engine selection, and guardrails with zero traffic |
| `celer_ping` | Send 1–20 diagnostic HTTP probes and return per-phase waterfall timings (`DNS`, `TCP`, `TLS`, `TTFB`, `Body`) |
| `celer_run` | Run a guardrail-bounded load test (URL or inline `scenario_yaml`) and return compact metrics, verdict, and bottleneck hint |
| `celer_ramp` | Automatically discover max sustainable RPS and breaking point (with optional binary-search `refine`) |
| `celer_compare` | Run statistical regression comparison between two reports or history aliases (`@prev`, `@last`, `@tag:<name>`) |
| `celer_doctor` | Inspect host OS readiness, core topology, ephemeral ports, and active MCP guardrail ceilings |

---

## Environment Variables, Data Directory & Exit Codes

### Environment Variables

| Variable | Effect |
| --- | --- |
| `CELER_HOME` | Overrides the default `~/.celer` home directory |
| `CELER_NO_HISTORY` | When set (`1` / `true`), skips saving runs to local history (same as `--no-history`) |
| `CELER_CLIPBOARD` | Supplies clipboard content for `--paste` in headless/CI environments |
| `CELER_CLUSTER_TOKEN` | Shared authentication token for `celer cluster run` and `celer cluster worker` |

### `~/.celer` Home Layout

```text
~/.celer/
├── celer.toml    # Global user configuration & profiles (overridden by ./celer.toml)
├── history/      # Secret-redacted run reports and index (@last, @prev, @tag:<name>)
├── snapshots/    # Mid-run TUI JSON snapshots and exported curl repro scripts
├── reports/      # Default directory for generated report artifacts
├── cache/        # Local cache storage
└── logs/         # Local log storage
```

### Deterministic Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success — benchmark completed and all SLO thresholds / comparisons passed |
| `1` | Runtime failure, I/O error, zero responses received, or generator saturation (`--fail-on-saturation`) |
| `2` | Invalid CLI usage, config/scenario parse error, or pre-socket guardrail violation |
| `3` | Interrupted by user (`Ctrl-C` / `q` during run) |
| `4` | SLO threshold gate failed (`--fail-if`) or statistically significant regression detected (`celer compare`) |

---

## CI/CD Integration Recipes

### GitHub Actions SLO Gate + PR Regression Comment

```yaml
name: Load Test Gate
on: [pull_request]

jobs:
  load-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install Celer
        run: |
          curl -fsSLO https://github.com/not-lucky/celer/releases/latest/download/celer-linux-x86_64.tar.gz
          tar -xzf celer-linux-x86_64.tar.gz
          sudo install -m 0755 celer /usr/local/bin/celer

      - name: Pre-flight System Check
        run: celer doctor

      - name: Run SLO-Gated Benchmark
        run: |
          celer --rate 1000 -z 30s --warmup 5s --no-tui \
            --allow-host 127.0.0.1 \
            --fail-if "co.p99 > 150ms" \
            --fail-if "error_rate > 0.5%" \
            --fail-on-saturation \
            --out-json candidate.json \
            --out-html report.html \
            --out-junit junit.xml \
            http://127.0.0.1:8080/api/health

      - name: Compare Against Baseline
        if: hashFiles('perf/baseline.json') != ''
        run: |
          celer compare perf/baseline.json candidate.json \
            --threshold 5% \
            --confidence 0.95 \
            --format markdown > comparison.md

      - name: Upload Reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: celer-reports
          path: |
            candidate.json
            report.html
            junit.xml
```

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option. The full texts are in [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE), and both are included in the prebuilt release archives.

Pick whichever suits you:

- **MIT** ([LICENSE-MIT](LICENSE-MIT)) — one page, no patent grant.
- **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) — also grants an express patent license (Section 3) with a patent-retaliation clause.

Either way you may use, copy, modify, merge, publish, distribute, sublicense, and sell Celer, including commercially.

---

Copyright (c) 2026 not-lucky.
