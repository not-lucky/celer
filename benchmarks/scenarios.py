"""Scenario definitions, fixture generation, and feature-overlap validation."""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from pathlib import Path

from benchmarks.schema import compute_scenario_fingerprint

# Lua done() hook runs once after benchmark completion (zero hot-path overhead).
WRK_DONE_LUA = """\
done = function(summary, latency, requests)
  io.write(string.format(
    '\\n__WRK_JSON__{"requests":%d,"duration_us":%d,"bytes":%d,"err_connect":%d,"err_read":%d,"err_write":%d,"err_status":%d,"err_timeout":%d,"min_us":%.3f,"mean_us":%.3f,"max_us":%.3f,"p50_us":%.3f,"p90_us":%.3f,"p95_us":%.3f,"p99_us":%.3f}\\n',
    summary.requests, summary.duration, summary.bytes,
    summary.errors.connect, summary.errors.read, summary.errors.write,
    summary.errors.status, summary.errors.timeout,
    latency.min, latency.mean, latency.max,
    latency:percentile(50.0), latency:percentile(90.0), latency:percentile(95.0), latency:percentile(99.0)
  ))
end
"""

POST_JSON_PAYLOAD = json.dumps(
    {
        "event": "benchmark_payload",
        "service": "celer-bench",
        "sequence": 1,
        "tags": ["http1", "post", "json", "echo"],
        "metrics": {"cpu": 0.42, "mem_mb": 256, "latency_budget_ms": 15},
        "padding": "x" * 820,
    },
    separators=(",", ":"),
)

CUSTOM_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Bench-Client", "celer-suite"),
    ("X-Request-Id", "req-0192837465"),
    ("X-Tenant-Id", "tenant-alpha"),
    ("Accept", "application/json"),
    ("Cache-Control", "no-cache"),
)

CELER_DYN_LUA = """\
local counter = 0
local paths = { "/a", "/b?size=64", "/c?size=256", "/d?size=512" }
function request()
  counter = counter + 1
  return {
    method = "GET",
    path = paths[(counter % 4) + 1],
    headers = { ["X-Seq"] = tostring(counter) },
  }
end
"""

WRK_DYN_LUA = """\
local counter = 0
local paths = { "/a", "/b?size=64", "/c?size=256", "/d?size=512" }
request = function()
  counter = counter + 1
  return wrk.format("GET", paths[(counter % 4) + 1], { ["X-Seq"] = tostring(counter) })
end
""" + WRK_DONE_LUA

MULTI_URL_PATHS: tuple[str, ...] = (
    "/a",
    "/b?size=256",
    "/c?size=1024",
    "/d?size=4096",
    "/e?header=X-Bench:1",
)


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    name: str
    category: str
    description: str
    path: str
    tools: tuple[str, ...]
    duration_secs: int
    concurrency: int
    method: str = "GET"
    protocol: str = "http1.1"  # "http1.1" | "h2c"
    rate_rps: int | None = None
    h2_streams: int = 1
    pipeline: int = 1
    headers: tuple[tuple[str, str], ...] = ()
    body: str | None = None
    disable_keepalive: bool = False
    follow_redirects: int = 0
    multi_url_paths: tuple[str, ...] = ()
    fresh_server_per_tool: bool = False
    co_focus: bool = False
    use_tls: bool = False
    use_lua: bool = False

    @property
    def fingerprint(self) -> str:
        return compute_scenario_fingerprint(
            {
                "scenario_id": self.scenario_id,
                "path": self.path,
                "method": self.method,
                "protocol": self.protocol,
                "duration_secs": self.duration_secs,
                "concurrency": self.concurrency,
                "rate_rps": self.rate_rps,
                "h2_streams": self.h2_streams,
                "pipeline": self.pipeline,
                "headers": list(self.headers),
                "body_len": len(self.body) if self.body else 0,
                "disable_keepalive": self.disable_keepalive,
                "follow_redirects": self.follow_redirects,
                "multi_url_paths": list(self.multi_url_paths),
                "use_tls": self.use_tls,
                "use_lua": self.use_lua,
            }
        )


@dataclass(frozen=True)
class RunFixtures:
    work_dir: Path
    wrk_done_lua: Path
    celer_dyn_lua: Path
    wrk_dyn_lua: Path
    post_body_file: Path
    ca_cert_file: Path | None = None


def build_scenarios() -> list[ScenarioSpec]:
    """Return all 17 duration-bound comparative scenarios in execution order."""
    scenarios = [
        # 1-3. Throughput & Concurrency Scaling
        ScenarioSpec(
            scenario_id="h1_get_c10",
            name="HTTP/1.1 GET (c=10)",
            category="Throughput",
            description="Plaintext HTTP/1.1 keep-alive GET / at low concurrency (10 connections).",
            path="/",
            tools=("celer", "oha", "wrk", "bombardier", "plow", "hey", "h2load", "k6"),
            duration_secs=2,
            concurrency=10,
        ),
        ScenarioSpec(
            scenario_id="h1_get_c64",
            name="HTTP/1.1 GET (c=64)",
            category="Throughput",
            description="Plaintext HTTP/1.1 keep-alive GET / at standard concurrency (64 connections).",
            path="/",
            tools=("celer", "oha", "wrk", "bombardier", "plow", "hey", "h2load", "k6"),
            duration_secs=2,
            concurrency=64,
        ),
        ScenarioSpec(
            scenario_id="h1_get_c256",
            name="HTTP/1.1 GET (c=256)",
            category="Throughput",
            description="Plaintext HTTP/1.1 keep-alive GET / at high concurrency (256 connections).",
            path="/",
            tools=("celer", "oha", "wrk", "bombardier", "plow", "hey", "h2load", "k6"),
            duration_secs=2,
            concurrency=256,
        ),
        # 4-5. Payload Sizes & Bandwidth
        ScenarioSpec(
            scenario_id="h1_body_1kb",
            name="HTTP/1.1 1 KiB Response",
            category="Payload",
            description="HTTP/1.1 GET /?size=1024 (1 KiB response body, c=64).",
            path="/?size=1024",
            tools=("celer", "oha", "wrk", "bombardier", "plow", "hey", "h2load", "k6"),
            duration_secs=2,
            concurrency=64,
        ),
        ScenarioSpec(
            scenario_id="h1_body_1mb",
            name="HTTP/1.1 1 MiB Response",
            category="Payload",
            description="HTTP/1.1 GET /?size=1048576 (1 MiB response body, c=32) testing transfer throughput.",
            path="/?size=1048576",
            tools=("celer", "oha", "wrk", "bombardier", "plow", "hey", "h2load", "k6"),
            duration_secs=2,
            concurrency=32,
        ),
        # 6. HTTP/1.1 Pipelining
        ScenarioSpec(
            scenario_id="h1_pipeline_d8",
            name="HTTP/1.1 Pipelining (depth=8)",
            category="Protocol",
            description="HTTP/1.1 pipelined GET / with 16 connections x depth 8.",
            path="/",
            tools=("celer", "h2load"),
            duration_secs=2,
            concurrency=16,
            pipeline=8,
        ),
        # 7-8. Request Mutations & Custom Headers
        ScenarioSpec(
            scenario_id="h1_post_json",
            name="HTTP/1.1 POST 1 KiB JSON",
            category="Mutation",
            description="HTTP/1.1 POST /?echo=1 with 1 KiB JSON body and normalized User-Agent (c=64).",
            path="/?echo=1",
            method="POST",
            headers=(
                ("Content-Type", "application/json"),
                ("User-Agent", "celer-bench"),
            ),
            body=POST_JSON_PAYLOAD,
            tools=("celer", "oha", "bombardier", "plow", "hey", "k6"),
            duration_secs=2,
            concurrency=64,
        ),
        ScenarioSpec(
            scenario_id="h1_custom_headers",
            name="HTTP/1.1 5 Custom Headers",
            category="Mutation",
            description="HTTP/1.1 GET / with 5 custom request headers (c=64).",
            path="/",
            headers=CUSTOM_HEADERS,
            tools=("celer", "oha", "wrk", "bombardier", "plow", "hey", "h2load"),
            duration_secs=2,
            concurrency=64,
        ),
        # 9. Redirect Following
        ScenarioSpec(
            scenario_id="h1_redirects",
            name="HTTP/1.1 302 Redirects",
            category="Protocol",
            description="HTTP/1.1 GET /?status=302&header=Location:/ following 1 redirect hop (c=32).",
            path="/?status=302&header=Location:/",
            follow_redirects=2,
            tools=("celer", "oha", "hey", "k6"),
            duration_secs=2,
            concurrency=32,
        ),
        # 10. Server Latency
        ScenarioSpec(
            scenario_id="h1_latency_10ms",
            name="HTTP/1.1 10ms Backend Latency",
            category="Latency",
            description="HTTP/1.1 GET /?delay=10ms simulating a 10ms backend (c=64).",
            path="/?delay=10ms",
            tools=("celer", "oha", "wrk", "bombardier", "plow", "hey", "k6"),
            duration_secs=2,
            concurrency=64,
        ),
        # 11. Mixed Error Status Codes
        ScenarioSpec(
            scenario_id="h1_mixed_errors",
            name="HTTP/1.1 Mixed 500/429 Errors",
            category="Faults",
            description="HTTP/1.1 GET /?status=500:0.10&status=429:0.05 (~15% non-2xx responses, c=64).",
            path="/?status=500:0.10&status=429:0.05",
            tools=("celer", "oha", "bombardier", "plow", "hey", "k6", "h2load"),
            duration_secs=2,
            concurrency=64,
        ),
        # 12. HTTP/2 Cleartext Multiplexing
        ScenarioSpec(
            scenario_id="h2c_multiplex_c16_m16",
            name="HTTP/2 (h2c) 16x16 Multiplex",
            category="HTTP/2",
            description="Cleartext HTTP/2 (h2c) GET / with 16 connections x 16 concurrent streams.",
            path="/",
            protocol="h2c",
            tools=("celer", "h2load"),
            duration_secs=2,
            concurrency=16,
            h2_streams=16,
        ),
        # 13. Multi-URL Workload
        ScenarioSpec(
            scenario_id="multi_url_mixed",
            name="Multi-URL 5-Endpoint Mix",
            category="Multi-URL",
            description="HTTP/1.1 multi-URL workload cycling across 5 paths/payload sizes (c=64).",
            path="/a",
            multi_url_paths=MULTI_URL_PATHS,
            tools=("celer", "oha", "h2load"),
            duration_secs=2,
            concurrency=64,
        ),
        # 14. Open-Loop Constant Rate (Fast)
        ScenarioSpec(
            scenario_id="open_loop_h1_5k",
            name="Open-Loop 5,000 RPS (HTTP/1.1)",
            category="Open-Loop",
            description="Constant-rate 5,000 RPS GET / (max concurrency 64, 12s for wrk2 calibration).",
            path="/",
            tools=("celer", "oha", "vegeta", "wrk2", "k6"),
            duration_secs=12,
            concurrency=64,
            rate_rps=5000,
        ),
        # 15. Open-Loop Coordinated Omission Queueing
        ScenarioSpec(
            scenario_id="open_loop_co_queue",
            name="Open-Loop CO Queueing (450 RPS)",
            category="Open-Loop",
            description="Constant-rate 450 RPS GET /?delay=15ms:10ms (c=8, stationary rho~0.84 with jitter bursts) comparing CO-corrected vs raw latency.",
            path="/?delay=15ms:10ms",
            tools=("celer", "oha", "wrk2"),
            duration_secs=12,
            concurrency=8,
            rate_rps=450,
            co_focus=True,
        ),
        # 16. Open-Loop HTTP/2 (h2c)
        ScenarioSpec(
            scenario_id="open_loop_h2c_5k",
            name="Open-Loop 5,000 RPS (h2c)",
            category="HTTP/2",
            description="Constant-rate 5,000 RPS cleartext HTTP/2 (h2c) GET / (max concurrency 64).",
            path="/",
            protocol="h2c",
            tools=("celer", "vegeta", "oha"),
            duration_secs=4,
            concurrency=64,
            rate_rps=5000,
        ),
        # 17-18. HTTPS / TLS 1.3 (verified via ephemeral local CA, zero --insecure)
        ScenarioSpec(
            scenario_id="https_h1_c64",
            name="HTTPS TLS 1.3 HTTP/1.1 (c=64)",
            category="TLS",
            description="HTTPS (TLS 1.3, verified ephemeral CA) HTTP/1.1 GET / at c=64.",
            path="/",
            protocol="https1.1",
            use_tls=True,
            tools=("celer", "oha", "bombardier", "plow", "hey", "k6"),
            duration_secs=2,
            concurrency=64,
        ),
        ScenarioSpec(
            scenario_id="https_h2_c16_m16",
            name="HTTPS TLS 1.3 HTTP/2 ALPN h2",
            category="TLS",
            description="HTTPS (TLS 1.3 ALPN h2, verified ephemeral CA) HTTP/2 GET / (c=16, 16 streams).",
            path="/",
            protocol="h2",
            use_tls=True,
            h2_streams=16,
            tools=("celer", "h2load", "oha", "bombardier", "hey", "k6"),
            duration_secs=2,
            concurrency=16,
        ),
        # 19. Lua 5.4 / LuaJIT Dynamic Request Scripting
        ScenarioSpec(
            scenario_id="lua_dynamic_c32",
            name="Lua Dynamic Requests (c=32)",
            category="Scripting",
            description="Per-request Lua script rotating 4 paths + dynamic X-Seq header (c=32).",
            path="/a",
            use_lua=True,
            tools=("celer", "wrk"),
            duration_secs=2,
            concurrency=32,
        ),
        # 20. Connection Lifecycle (MUST RUN LAST to prevent TIME_WAIT carryover)
        ScenarioSpec(
            scenario_id="h1_no_keepalive",
            name="HTTP/1.1 No Keep-Alive",
            category="Lifecycle",
            description="HTTP/1.1 GET /?delay=10ms with keep-alive disabled (c=32, fresh server port per tool).",
            path="/?delay=10ms",
            disable_keepalive=True,
            fresh_server_per_tool=True,
            tools=("celer", "oha", "hey", "vegeta", "k6"),
            duration_secs=2,
            concurrency=32,
        ),
    ]
    validate_scenarios(scenarios)
    return scenarios


def validate_scenarios(scenarios: list[ScenarioSpec]) -> None:
    """Enforce feature-overlap rule (celer + >=1 other tool) and unique IDs."""
    seen: set[str] = set()
    for spec in scenarios:
        if spec.scenario_id in seen:
            raise ValueError(f"Duplicate scenario_id: {spec.scenario_id}")
        seen.add(spec.scenario_id)
        if "celer" not in spec.tools:
            raise ValueError(f"Scenario {spec.scenario_id} must include 'celer'")
        if len(set(spec.tools)) < 2:
            raise ValueError(
                f"Scenario {spec.scenario_id} must include at least one other tool alongside celer"
            )
        if spec.duration_secs <= 0:
            raise ValueError(f"Scenario {spec.scenario_id} must be duration-bound (>0s)")


def deterministic_tool_order(scenario_id: str, tools: tuple[str, ...]) -> list[str]:
    """Return a deterministic shuffled tool order per scenario to avoid ordering bias."""
    rng = random.Random(f"celer-bench:{scenario_id}")
    ordered = list(tools)
    rng.shuffle(ordered)
    return ordered


def create_fixtures(work_dir: Path, ca_cert_file: Path | None = None) -> RunFixtures:
    """Materialize shared benchmark fixture files in a temporary working directory."""
    work_dir.mkdir(parents=True, exist_ok=True)
    wrk_done_lua = work_dir / "wrk_done.lua"
    wrk_done_lua.write_text(WRK_DONE_LUA, encoding="utf-8")

    celer_dyn_lua = work_dir / "celer_dyn.lua"
    celer_dyn_lua.write_text(CELER_DYN_LUA, encoding="utf-8")

    wrk_dyn_lua = work_dir / "wrk_dyn.lua"
    wrk_dyn_lua.write_text(WRK_DYN_LUA, encoding="utf-8")

    post_body_file = work_dir / "post_body.json"
    post_body_file.write_text(POST_JSON_PAYLOAD, encoding="utf-8")

    return RunFixtures(
        work_dir=work_dir,
        wrk_done_lua=wrk_done_lua,
        celer_dyn_lua=celer_dyn_lua,
        wrk_dyn_lua=wrk_dyn_lua,
        post_body_file=post_body_file,
        ca_cert_file=ca_cert_file,
    )


def write_urls_file(work_dir: Path, scenario_id: str, base_url: str, paths: tuple[str, ...]) -> Path:
    """Write a one-URL-per-line file for multi-URL tools."""
    urls_path = work_dir / f"{scenario_id}_urls.txt"
    lines = [f"{base_url}{p}" for p in paths]
    urls_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return urls_path


def write_k6_script(work_dir: Path, spec: ScenarioSpec, target_url: str) -> Path:
    """Generate a parameterized k6 script using json.dumps (zero raw interpolation)."""
    if spec.rate_rps is not None:
        scenario_cfg: dict[str, object] = {
            "executor": "constant-arrival-rate",
            "rate": spec.rate_rps,
            "timeUnit": "1s",
            "duration": f"{spec.duration_secs}s",
            "preAllocatedVUs": spec.concurrency,
            "maxVUs": spec.concurrency,
            "gracefulStop": "1s",
        }
    else:
        scenario_cfg = {
            "executor": "constant-vus",
            "vus": spec.concurrency,
            "duration": f"{spec.duration_secs}s",
            "gracefulStop": "1s",
        }

    options_obj: dict[str, object] = {
        "discardResponseBodies": True,
        "noConnectionReuse": spec.disable_keepalive,
        "scenarios": {"bench": scenario_cfg},
    }
    params_obj: dict[str, object] = {
        "headers": dict(spec.headers),
        "redirects": spec.follow_redirects,
        "timeout": "5s",
    }

    script = (
        "import http from 'k6/http';\n"
        f"export const options = {json.dumps(options_obj)};\n"
        f"const METHOD = {json.dumps(spec.method)};\n"
        f"const TARGET_URL = {json.dumps(target_url)};\n"
        f"const BODY = {json.dumps(spec.body)};\n"
        f"const PARAMS = {json.dumps(params_obj)};\n"
        "export default function () {\n"
        "  http.request(METHOD, TARGET_URL, BODY, PARAMS);\n"
        "}\n"
    )
    script_path = work_dir / f"{spec.scenario_id}_k6.js"
    script_path.write_text(script, encoding="utf-8")
    return script_path
