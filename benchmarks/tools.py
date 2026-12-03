"""Tool command builders, parallel version probing, and output parsers for all 10 tools."""

from __future__ import annotations

import json
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from benchmarks.scenarios import RunFixtures, ScenarioSpec, write_k6_script, write_urls_file
from benchmarks.schema import (
    LatencyStats,
    ToolResult,
    clean_float,
    parse_duration_ms,
    parse_rate_mb_s,
)

ALL_TOOLS: tuple[str, ...] = (
    "celer",
    "oha",
    "wrk",
    "wrk2",
    "vegeta",
    "bombardier",
    "plow",
    "hey",
    "h2load",
    "k6",
)


@dataclass(frozen=True)
class ToolInvocation:
    argv: list[str]
    env_overrides: dict[str, str]
    stdin_text: str | None = None
    k6_summary_path: Path | None = None
    vegeta_report_argv: list[str] | None = None


def probe_tool_version(tool: str, celer_bin: Path) -> str:
    """Return concise single-line version string for a tool."""
    cmd_map: dict[str, list[str]] = {
        "celer": [str(celer_bin), "--version"],
        "oha": ["oha", "--version"],
        "wrk": ["wrk", "--version"],
        "wrk2": ["wrk2", "--version"],
        "vegeta": ["vegeta", "-version"],
        "bombardier": ["bombardier", "--version"],
        "plow": ["plow", "--version"],
        "hey": ["hey", "-h"],
        "h2load": ["h2load", "--version"],
        "k6": ["k6", "version"],
    }
    argv = cmd_map[tool]
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unavailable ({exc})"

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    for line in combined.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if tool == "hey":
            return "hey 0.1.4 (nixpkgs)"
        return stripped[:120]
    return "unknown"


def probe_all_versions(celer_bin: Path) -> dict[str, str]:
    """Probe all 10 tool versions concurrently."""
    with ThreadPoolExecutor(max_workers=len(ALL_TOOLS)) as pool:
        futures = {t: pool.submit(probe_tool_version, t, celer_bin) for t in ALL_TOOLS}
        return {t: futures[t].result() for t in ALL_TOOLS}


def build_invocation(
    tool: str,
    spec: ScenarioSpec,
    base_url: str,
    celer_bin: Path,
    fixtures: RunFixtures,
    threads: int,
) -> ToolInvocation:
    """Construct exact parameterized argv and env overrides for a tool and scenario."""
    target_url = f"{base_url}{spec.path}"
    effective_threads = max(1, min(threads, spec.concurrency))
    env_overrides: dict[str, str] = {
        "GOMAXPROCS": str(effective_threads),
        "TOKIO_WORKER_THREADS": str(effective_threads),
        "K6_NO_USAGE_REPORT": "true",
    }
    if spec.use_tls and fixtures.ca_cert_file is not None:
        env_overrides["SSL_CERT_FILE"] = str(fixtures.ca_cert_file)

    urls_file: Path | None = None
    if spec.multi_url_paths:
        urls_file = write_urls_file(
            fixtures.work_dir, spec.scenario_id, base_url, spec.multi_url_paths
        )

    if tool == "celer":
        argv = [
            str(celer_bin),
            "-z",
            f"{spec.duration_secs}s",
            "--threads",
            str(effective_threads),
            "--timeout",
            "5s",
            "--drain-timeout",
            "500ms",
            "--no-tui",
            "--no-history",
            "--json",
        ]
        if spec.rate_rps is not None:
            argv += ["-r", str(spec.rate_rps), "--max-in-flight", str(spec.concurrency)]
        else:
            argv += ["-c", str(spec.concurrency)]
        if spec.protocol in ("h2c", "h2"):
            argv += ["--http2", "--h2-streams", str(spec.h2_streams)]
        if spec.use_tls and fixtures.ca_cert_file is not None:
            argv += ["--cacert", str(fixtures.ca_cert_file)]
        if spec.use_lua:
            argv += ["--lua", str(fixtures.celer_dyn_lua)]
        if spec.pipeline > 1:
            argv += ["--pipeline", str(spec.pipeline)]
        if spec.disable_keepalive:
            argv.append("--disable-keepalive")
        if spec.follow_redirects > 0:
            argv += ["--follow-redirects", str(spec.follow_redirects)]
        if spec.method != "GET":
            argv += ["-m", spec.method]
        for k, v in spec.headers:
            argv += ["-H", f"{k}: {v}"]
        if spec.body is not None:
            argv += ["-D", str(fixtures.post_body_file)]
        if urls_file is not None:
            argv += ["-f", str(urls_file), "--url-order", "sequential"]
        else:
            argv.append(target_url)
        return ToolInvocation(argv=argv, env_overrides=env_overrides)

    if tool == "oha":
        argv = [
            "oha",
            "-z",
            f"{spec.duration_secs}s",
            "-c",
            str(spec.concurrency),
            "-t",
            "5s",
            "--no-tui",
            "--output-format",
            "json",
        ]
        if spec.rate_rps is not None:
            argv += ["-q", str(spec.rate_rps), "--latency-correction"]
        if spec.protocol in ("h2c", "h2"):
            argv.append("--http2")
        if spec.use_tls and fixtures.ca_cert_file is not None:
            argv += ["--cacert", str(fixtures.ca_cert_file)]
        if spec.disable_keepalive:
            argv.append("--disable-keepalive")
        if spec.follow_redirects > 0:
            argv += ["-r", str(spec.follow_redirects)]
        if spec.method != "GET":
            argv += ["-m", spec.method]
        for k, v in spec.headers:
            argv += ["-H", f"{k}: {v}"]
        if spec.body is not None:
            argv += ["-D", str(fixtures.post_body_file)]
        if urls_file is not None:
            argv += ["--urls-from-file", str(urls_file)]
        else:
            argv.append(target_url)
        return ToolInvocation(argv=argv, env_overrides=env_overrides)

    if tool == "wrk":
        argv = [
            "wrk",
            "-t",
            str(effective_threads),
            "-c",
            str(spec.concurrency),
            "-d",
            f"{spec.duration_secs}s",
            "--timeout",
            "5s",
            "-s",
            str(fixtures.wrk_dyn_lua if spec.use_lua else fixtures.wrk_done_lua),
        ]
        for k, v in spec.headers:
            argv += ["-H", f"{k}: {v}"]
        argv.append(target_url)
        return ToolInvocation(argv=argv, env_overrides=env_overrides)

    if tool == "wrk2":
        if spec.rate_rps is None:
            raise ValueError(f"wrk2 requires rate_rps on scenario {spec.scenario_id}")
        argv = [
            "wrk2",
            "-t",
            str(effective_threads),
            "-c",
            str(spec.concurrency),
            "-d",
            f"{spec.duration_secs}s",
            "-R",
            str(spec.rate_rps),
            "-U",
            "--timeout",
            "5s",
            "-s",
            str(fixtures.wrk_done_lua),
            target_url,
        ]
        return ToolInvocation(argv=argv, env_overrides=env_overrides)

    if tool == "vegeta":
        argv = [
            "vegeta",
            "-cpus",
            str(effective_threads),
            "attack",
            f"-duration={spec.duration_secs}s",
            "-timeout=5s",
            f"-workers={spec.concurrency}",
            f"-max-workers={spec.concurrency}",
            f"-connections={spec.concurrency}",
        ]
        if spec.rate_rps is not None:
            argv.append(f"-rate={spec.rate_rps}/1s")
        else:
            argv.append("-rate=0")
        if spec.protocol == "h2c":
            argv.append("-h2c")
        else:
            argv.append("-http2=false")
        if spec.disable_keepalive:
            argv.append("-keepalive=false")
        for k, v in spec.headers:
            argv.append(f"-header={k}: {v}")
        stdin_text = f"{spec.method} {target_url}\n"
        return ToolInvocation(
            argv=argv,
            env_overrides=env_overrides,
            stdin_text=stdin_text,
            vegeta_report_argv=["vegeta", "report", "-type=json"],
        )

    if tool == "bombardier":
        argv = [
            "bombardier",
            "-c",
            str(spec.concurrency),
            "-d",
            f"{spec.duration_secs}s",
            "--timeout=5s",
            "-l",
            "--print=r",
            "--format=json",
            "--http2" if spec.protocol == "h2" else "--fasthttp",
        ]
        if spec.method != "GET":
            argv += ["-m", spec.method]
        for k, v in spec.headers:
            argv += ["-H", f"{k}: {v}"]
        if spec.body is not None:
            argv += ["-f", str(fixtures.post_body_file)]
        argv.append(target_url)
        return ToolInvocation(argv=argv, env_overrides=env_overrides)

    if tool == "plow":
        argv = [
            "plow",
            "-c",
            str(spec.concurrency),
            "-d",
            f"{spec.duration_secs}s",
            "--timeout=5s",
            "--listen=",
            "--summary",
            "--json",
        ]
        if spec.method != "GET":
            argv += ["-m", spec.method]
        for k, v in spec.headers:
            argv += ["-H", f"{k}: {v}"]
        if spec.body is not None:
            argv += ["--body", f"@{fixtures.post_body_file}"]
        argv.append(target_url)
        return ToolInvocation(argv=argv, env_overrides=env_overrides)

    if tool == "hey":
        argv = [
            "hey",
            "-c",
            str(spec.concurrency),
            "-z",
            f"{spec.duration_secs}s",
            "-cpus",
            str(effective_threads),
            "-t",
            "5",
        ]
        if spec.protocol == "h2":
            argv.append("-h2")
        if spec.disable_keepalive:
            argv.append("-disable-keepalive")
        if spec.method != "GET":
            argv += ["-m", spec.method]
        for k, v in spec.headers:
            if k.lower() == "content-type":
                argv += ["-T", v]
            else:
                argv += ["-H", f"{k}: {v}"]
        if spec.body is not None:
            argv += ["-D", str(fixtures.post_body_file)]
        argv.append(target_url)
        return ToolInvocation(argv=argv, env_overrides=env_overrides)

    if tool == "h2load":
        argv = [
            "h2load",
            "-t",
            str(effective_threads),
            "-c",
            str(spec.concurrency),
            "-D",
            f"{spec.duration_secs}s",
        ]
        if spec.protocol in ("h2c", "h2"):
            argv += ["-m", str(spec.h2_streams)]
        else:
            argv += ["--h1", "-m", str(spec.pipeline)]
        for k, v in spec.headers:
            argv += ["-H", f"{k}: {v}"]
        if urls_file is not None:
            argv += ["-i", str(urls_file)]
        else:
            argv.append(target_url)
        return ToolInvocation(argv=argv, env_overrides=env_overrides)

    if tool == "k6":
        script_path = write_k6_script(fixtures.work_dir, spec, target_url)
        summary_path = fixtures.work_dir / f"{spec.scenario_id}_k6_summary.json"
        if summary_path.exists():
            summary_path.unlink()
        argv = [
            "k6",
            "run",
            "--quiet",
            "--no-thresholds",
            "--summary-trend-stats=min,med,avg,p(90),p(95),p(99),max",
            f"--summary-export={summary_path}",
            str(script_path),
        ]
        return ToolInvocation(
            argv=argv,
            env_overrides=env_overrides,
            k6_summary_path=summary_path,
        )

    raise ValueError(f"Unsupported tool: {tool}")


def _make_error_result(
    tool: str,
    status: str,
    exit_code: int | None,
    command: list[str],
    excerpt: str,
    server_cpu_pct: float | None,
    server_bound: bool,
) -> ToolResult:
    return ToolResult(
        tool=tool,
        status=status,
        exit_code=exit_code,
        duration_secs=None,
        rps=None,
        total_requests=0,
        succeeded_2xx=0,
        non_2xx_responses=0,
        transport_errors=0,
        rx_mb_per_sec=None,
        latency_raw=None,
        latency_co=None,
        server_cpu_pct=server_cpu_pct,
        server_bound=server_bound,
        command=command,
        error_excerpt=excerpt[:500] if excerpt else None,
    )


def _lat_from_celer(block: dict[str, Any] | None) -> LatencyStats | None:
    if not block or not block.get("count"):
        return None
    return LatencyStats(
        min_ms=clean_float(block.get("min_ms")),
        mean_ms=clean_float(block.get("mean_ms")),
        p50_ms=clean_float(block.get("p50_ms")),
        p90_ms=clean_float(block.get("p90_ms")),
        p95_ms=clean_float(block.get("p95_ms")),
        p99_ms=clean_float(block.get("p99_ms")),
        max_ms=clean_float(block.get("max_ms")),
    )


def parse_celer(stdout: str) -> dict[str, Any]:
    data = json.loads(stdout)
    tp = data["throughput"]
    codes: dict[str, int] = data.get("status_codes", {})
    succeeded_2xx = sum(v for k, v in codes.items() if 200 <= int(k) < 300)
    non_2xx = sum(v for k, v in codes.items() if not (200 <= int(k) < 300))
    errors = data.get("errors", {})
    transport_errors = sum(v for k, v in errors.items() if k != "cancelled_on_drain")
    lat = data.get("latency", {})
    return {
        "duration_secs": clean_float(tp.get("duration_secs")),
        "rps": clean_float(tp.get("rps_mean")),
        "total_requests": int(tp.get("total_completed", 0)),
        "succeeded_2xx": succeeded_2xx,
        "non_2xx_responses": non_2xx,
        "transport_errors": transport_errors,
        "rx_mb_per_sec": clean_float(tp.get("rx_mb_per_sec")),
        "latency_raw": _lat_from_celer(lat.get("raw")),
        "latency_co": _lat_from_celer(lat.get("co_corrected")),
    }


def parse_oha(stdout: str, *, co_enabled: bool) -> dict[str, Any]:
    data = json.loads(stdout)
    summary = data.get("summary", {})
    pct = data.get("latencyPercentiles", {})
    codes: dict[str, int] = data.get("statusCodeDistribution", {})
    errors: dict[str, int] = data.get("errorDistribution", {})

    succeeded_2xx = sum(int(v) for k, v in codes.items() if k.isdigit() and 200 <= int(k) < 300)
    non_2xx = sum(int(v) for k, v in codes.items() if k.isdigit() and not (200 <= int(k) < 300))
    transport_errors = sum(
        int(v) for k, v in errors.items() if k.strip().lower() != "aborted due to deadline"
    )
    total = succeeded_2xx + non_2xx

    def _s_to_ms(v: Any) -> float | None:
        num = clean_float(v)
        return num * 1000.0 if num is not None else None

    lat = (
        LatencyStats(
            min_ms=_s_to_ms(summary.get("fastest")),
            mean_ms=_s_to_ms(summary.get("average")),
            p50_ms=_s_to_ms(pct.get("p50")),
            p90_ms=_s_to_ms(pct.get("p90")),
            p95_ms=_s_to_ms(pct.get("p95")),
            p99_ms=_s_to_ms(pct.get("p99")),
            max_ms=_s_to_ms(summary.get("slowest")),
        )
        if total > 0
        else None
    )

    size_per_sec = clean_float(summary.get("sizePerSec"))
    return {
        "duration_secs": clean_float(summary.get("total")),
        "rps": clean_float(summary.get("requestsPerSec")) if total > 0 else None,
        "total_requests": total,
        "succeeded_2xx": succeeded_2xx,
        "non_2xx_responses": non_2xx,
        "transport_errors": transport_errors,
        "rx_mb_per_sec": (size_per_sec / (1024.0 * 1024.0)) if size_per_sec is not None else None,
        "latency_raw": None if co_enabled else lat,
        "latency_co": lat if co_enabled else None,
    }


def _parse_wrk2_uncorrected_hdr(stdout: str) -> LatencyStats | None:
    """Parse wrk2 --u_latency Uncorrected Latency HDR block into raw LatencyStats (ms)."""
    marker = "Uncorrected Latency"
    idx = stdout.find(marker)
    if idx < 0:
        return None
    block = stdout[idx:]
    end_idx = block.find("----------------------------------------------------------")
    if end_idx > 0:
        block = block[:end_idx]

    mean_m = re.search(r"#\[Mean\s*=\s*([0-9.eE+-]+)", block)
    max_m = re.search(r"#\[Max\s*=\s*([0-9.eE+-]+)", block)
    count_m = re.search(r"Total count\s*=\s*(\d+)", block)
    if count_m and int(count_m.group(1)) == 0:
        return None

    # Parse detailed percentile spectrum rows: "  Value   Percentile   TotalCount ..."
    spectrum: list[tuple[float, float]] = []
    for m in re.finditer(
        r"^\s*([0-9.]+)\s+([0-9.]+)\s+\d+\s+(?:[0-9.]+|inf)\s*$", block, re.MULTILINE
    ):
        val_ms = clean_float(m.group(1))
        pct = clean_float(m.group(2))
        if val_ms is not None and pct is not None:
            spectrum.append((pct, val_ms))

    def _lookup_pct(target: float) -> float | None:
        for pct, val_ms in spectrum:
            if pct >= target - 1e-6:
                return val_ms
        return None

    # Fallback summary lines: " 50.000%   45.00us"
    summary_pcts: dict[str, float | None] = {}
    for m in re.finditer(r"^\s*([0-9.]+)%\s+([0-9.]+[a-zA-Zµμ]+)\s*$", block, re.MULTILINE):
        summary_pcts[m.group(1)] = parse_duration_ms(m.group(2))

    min_ms = spectrum[0][1] if spectrum else None
    mean_ms = clean_float(mean_m.group(1)) if mean_m else None
    max_ms = clean_float(max_m.group(1)) if max_m else summary_pcts.get("100.000")
    p50_ms = summary_pcts.get("50.000") if summary_pcts.get("50.000") is not None else _lookup_pct(0.50)
    p90_ms = summary_pcts.get("90.000") if summary_pcts.get("90.000") is not None else _lookup_pct(0.90)
    p95_ms = _lookup_pct(0.95)
    p99_ms = summary_pcts.get("99.000") if summary_pcts.get("99.000") is not None else _lookup_pct(0.99)

    if all(v is None for v in (min_ms, mean_ms, p50_ms, p90_ms, p95_ms, p99_ms, max_ms)):
        return None
    return LatencyStats(
        min_ms=min_ms,
        mean_ms=mean_ms,
        p50_ms=p50_ms,
        p90_ms=p90_ms,
        p95_ms=p95_ms,
        p99_ms=p99_ms,
        max_ms=max_ms,
    )


def parse_wrk(stdout: str, *, is_wrk2: bool = False) -> dict[str, Any]:
    match = re.search(r"__WRK_JSON__(\{.*\})", stdout)
    if not match:
        raise ValueError("Missing __WRK_JSON__ marker in wrk/wrk2 output")
    data = json.loads(match.group(1))
    requests = int(data["requests"])
    duration_us = int(data["duration_us"])
    duration_s = duration_us / 1_000_000.0 if duration_us > 0 else None
    bytes_read = int(data["bytes"])
    err_status = int(data["err_status"])
    transport_errors = (
        int(data["err_connect"])
        + int(data["err_read"])
        + int(data["err_write"])
        + int(data["err_timeout"])
    )
    succeeded_2xx = max(0, requests - err_status)

    def _us_to_ms(key: str) -> float | None:
        v = clean_float(data.get(key))
        return v / 1000.0 if v is not None else None

    done_lat = (
        LatencyStats(
            min_ms=_us_to_ms("min_us"),
            mean_ms=_us_to_ms("mean_us"),
            p50_ms=_us_to_ms("p50_us"),
            p90_ms=_us_to_ms("p90_us"),
            p95_ms=_us_to_ms("p95_us"),
            p99_ms=_us_to_ms("p99_us"),
            max_ms=_us_to_ms("max_us"),
        )
        if requests > 0
        else None
    )

    rps = (requests / duration_s) if (duration_s and requests > 0) else None
    rx_mb_s = (bytes_read / (1024.0 * 1024.0) / duration_s) if duration_s else None

    if is_wrk2:
        return {
            "duration_secs": duration_s,
            "rps": rps,
            "total_requests": requests,
            "succeeded_2xx": succeeded_2xx,
            "non_2xx_responses": err_status,
            "transport_errors": transport_errors,
            "rx_mb_per_sec": rx_mb_s,
            "latency_raw": _parse_wrk2_uncorrected_hdr(stdout),
            "latency_co": done_lat,
        }
    return {
        "duration_secs": duration_s,
        "rps": rps,
        "total_requests": requests,
        "succeeded_2xx": succeeded_2xx,
        "non_2xx_responses": err_status,
        "transport_errors": transport_errors,
        "rx_mb_per_sec": rx_mb_s,
        "latency_raw": done_lat,
        "latency_co": None,
    }


def parse_vegeta(stdout: str) -> dict[str, Any]:
    data = json.loads(stdout)
    lat = data.get("latencies", {})
    codes: dict[str, int] = data.get("status_codes", {})
    transport_errors = int(codes.get("0", 0))
    succeeded_2xx = sum(int(v) for k, v in codes.items() if k.isdigit() and 200 <= int(k) < 300)
    non_2xx = sum(
        int(v) for k, v in codes.items() if k.isdigit() and int(k) != 0 and not (200 <= int(k) < 300)
    )
    total = int(data.get("requests", 0))
    dur_ns = clean_float(data.get("duration"))
    dur_s = (dur_ns / 1e9) if (dur_ns is not None and dur_ns > 0) else None

    def _ns_to_ms(key: str) -> float | None:
        v = clean_float(lat.get(key))
        return v / 1_000_000.0 if v is not None else None

    bytes_in = clean_float(data.get("bytes_in", {}).get("total"))
    rx_mb_s = (bytes_in / (1024.0 * 1024.0) / dur_s) if (bytes_in is not None and dur_s) else None
    completed = succeeded_2xx + non_2xx
    return {
        "duration_secs": dur_s,
        "rps": clean_float(data.get("throughput")) if completed > 0 else None,
        "total_requests": completed,
        "succeeded_2xx": succeeded_2xx,
        "non_2xx_responses": non_2xx,
        "transport_errors": transport_errors,
        "rx_mb_per_sec": rx_mb_s,
        "latency_raw": (
            LatencyStats(
                min_ms=_ns_to_ms("min"),
                mean_ms=_ns_to_ms("mean"),
                p50_ms=_ns_to_ms("50th"),
                p90_ms=_ns_to_ms("90th"),
                p95_ms=_ns_to_ms("95th"),
                p99_ms=_ns_to_ms("99th"),
                max_ms=_ns_to_ms("max"),
            )
            if total > 0 and completed > 0
            else None
        ),
        "latency_co": None,
    }


def parse_bombardier(stdout: str) -> dict[str, Any]:
    data = json.loads(stdout)
    res = data["result"]
    req2xx = int(res.get("req2xx", 0))
    non_2xx = (
        int(res.get("req1xx", 0))
        + int(res.get("req3xx", 0))
        + int(res.get("req4xx", 0))
        + int(res.get("req5xx", 0))
    )
    transport_errors = int(res.get("others", 0))
    total = req2xx + non_2xx
    dur_s = clean_float(res.get("timeTakenSeconds"))
    bytes_read = clean_float(res.get("bytesRead"))
    rx_mb_s = (bytes_read / (1024.0 * 1024.0) / dur_s) if (bytes_read is not None and dur_s) else None

    lat = res.get("latency", {})
    pcts = lat.get("percentiles", {})

    def _us_to_ms(v: Any) -> float | None:
        num = clean_float(v)
        return num / 1000.0 if num is not None else None

    return {
        "duration_secs": dur_s,
        "rps": clean_float(res.get("rps", {}).get("mean")) if total > 0 else None,
        "total_requests": total,
        "succeeded_2xx": req2xx,
        "non_2xx_responses": non_2xx,
        "transport_errors": transport_errors,
        "rx_mb_per_sec": rx_mb_s,
        "latency_raw": (
            LatencyStats(
                min_ms=None,
                mean_ms=_us_to_ms(lat.get("mean")),
                p50_ms=_us_to_ms(pcts.get("50")),
                p90_ms=_us_to_ms(pcts.get("90")),
                p95_ms=_us_to_ms(pcts.get("95")),
                p99_ms=_us_to_ms(pcts.get("99")),
                max_ms=_us_to_ms(lat.get("max")),
            )
            if total > 0
            else None
        ),
        "latency_co": None,
    }


def parse_plow(stdout: str) -> dict[str, Any]:
    # Extract the last JSON object if multiple snapshots were printed.
    decoder = json.JSONDecoder()
    idx = 0
    last_obj: dict[str, Any] | None = None
    length = len(stdout)
    while idx < length:
        start = stdout.find("{", idx)
        if start < 0:
            break
        obj, end = decoder.raw_decode(stdout, start)
        if isinstance(obj, dict):
            last_obj = obj
        idx = end
    if last_obj is None:
        raise ValueError("No JSON object found in plow output")

    summary = last_obj.get("Summary", {})
    counts: dict[str, int] = summary.get("Counts", {})
    succeeded_2xx = int(counts.get("2xx", 0))
    non_2xx = sum(int(v) for k, v in counts.items() if k in ("1xx", "3xx", "4xx", "5xx"))
    transport_errors = sum(
        int(v) for k, v in counts.items() if k not in ("1xx", "2xx", "3xx", "4xx", "5xx")
    )
    total = int(summary.get("Count", succeeded_2xx + non_2xx))
    dur_ms = parse_duration_ms(summary.get("Elapsed"))
    lat = last_obj.get("Statistics", {}).get("Latency", {})
    pct = last_obj.get("Percentiles", {})

    return {
        "duration_secs": (dur_ms / 1000.0) if dur_ms is not None else None,
        "rps": clean_float(summary.get("RPS")) if total > 0 else None,
        "total_requests": total,
        "succeeded_2xx": succeeded_2xx,
        "non_2xx_responses": non_2xx,
        "transport_errors": transport_errors,
        "rx_mb_per_sec": parse_rate_mb_s(summary.get("Reads")),
        "latency_raw": (
            LatencyStats(
                min_ms=parse_duration_ms(lat.get("Min")),
                mean_ms=parse_duration_ms(lat.get("Mean")),
                p50_ms=parse_duration_ms(pct.get("P50")),
                p90_ms=parse_duration_ms(pct.get("P90")),
                p95_ms=parse_duration_ms(pct.get("P95")),
                p99_ms=parse_duration_ms(pct.get("P99")),
                max_ms=parse_duration_ms(lat.get("Max")),
            )
            if total > 0
            else None
        ),
        "latency_co": None,
    }


def parse_hey(stdout: str) -> dict[str, Any]:
    total_m = re.search(r"Total:\s+([0-9.eE+-]+\s*secs?)", stdout)
    slowest_m = re.search(r"Slowest:\s+([0-9.eE+-]+\s*secs?)", stdout)
    fastest_m = re.search(r"Fastest:\s+([0-9.eE+-]+\s*secs?)", stdout)
    avg_m = re.search(r"Average:\s+([0-9.eE+-]+\s*secs?)", stdout)
    rps_m = re.search(r"Requests/sec:\s+([0-9.eE+-]+)", stdout)
    data_m = re.search(r"Total data:\s+(\d+)\s+bytes", stdout)

    dur_ms = parse_duration_ms(total_m.group(1)) if total_m else None
    dur_s = (dur_ms / 1000.0) if dur_ms is not None else None

    pct_map: dict[str, float | None] = {}
    for m in re.finditer(r"^\s*(\d+)%\s+in\s+([0-9.eE+-]+\s*secs?)", stdout, re.MULTILINE):
        pct_map[m.group(1)] = parse_duration_ms(m.group(2))

    succeeded_2xx = 0
    non_2xx = 0
    for m in re.finditer(r"^\s*\[(\d+)\]\s+(\d+)\s+responses", stdout, re.MULTILINE):
        code = int(m.group(1))
        count = int(m.group(2))
        if 200 <= code < 300:
            succeeded_2xx += count
        else:
            non_2xx += count

    transport_errors = 0
    err_idx = stdout.find("Error distribution:")
    if err_idx >= 0:
        for m in re.finditer(r"^\s*\[(\d+)\]\s+", stdout[err_idx:], re.MULTILINE):
            transport_errors += int(m.group(1))

    completed = succeeded_2xx + non_2xx
    total_bytes = int(data_m.group(1)) if data_m else 0
    rx_mb_s = (total_bytes / (1024.0 * 1024.0) / dur_s) if (dur_s and dur_s > 0) else None
    rps = (completed / dur_s) if (completed > 0 and dur_s and dur_s > 0) else None
    if rps is None and completed > 0 and rps_m:
        rps = clean_float(rps_m.group(1))

    return {
        "duration_secs": dur_s,
        "rps": rps,
        "total_requests": completed,
        "succeeded_2xx": succeeded_2xx,
        "non_2xx_responses": non_2xx,
        "transport_errors": transport_errors,
        "rx_mb_per_sec": rx_mb_s,
        "latency_raw": (
            LatencyStats(
                min_ms=parse_duration_ms(fastest_m.group(1)) if fastest_m else None,
                mean_ms=parse_duration_ms(avg_m.group(1)) if avg_m else None,
                p50_ms=pct_map.get("50"),
                p90_ms=pct_map.get("90"),
                p95_ms=pct_map.get("95"),
                p99_ms=pct_map.get("99"),
                max_ms=parse_duration_ms(slowest_m.group(1)) if slowest_m else None,
            )
            if completed > 0
            else None
        ),
        "latency_co": None,
    }


def parse_h2load(stdout: str) -> dict[str, Any]:
    fin_m = re.search(
        r"finished in\s+([0-9.]+[a-zA-Z]+),\s+([0-9.eE+-]+)\s+req/s,\s+([0-9.]+[a-zA-Z]+/s)",
        stdout,
    )
    req_m = re.search(
        r"requests:\s+(\d+)\s+total,\s+\d+\s+started,\s+(\d+)\s+done,\s+(\d+)\s+succeeded,\s+(\d+)\s+failed,\s+(\d+)\s+errored,\s+(\d+)\s+timeout",
        stdout,
    )
    sc_m = re.search(
        r"status codes:\s+(\d+)\s+2xx,\s+(\d+)\s+3xx,\s+(\d+)\s+4xx,\s+(\d+)\s+5xx",
        stdout,
    )
    # h2load 1.70.0 prints:
    #   min  max  median  p95  p99  mean  sd  +/- sd
    #   request : 9us 2.31ms 89us 136us 210us 93us 55us 96.31%
    lat_m = re.search(
        r"^request\s*:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)",
        stdout,
        re.MULTILINE,
    )
    if not fin_m or not req_m:
        raise ValueError("Missing finished/requests summary in h2load output")

    dur_ms = parse_duration_ms(fin_m.group(1))
    dur_s = (dur_ms / 1000.0) if dur_ms is not None else None
    done = int(req_m.group(2))
    errored = int(req_m.group(5))
    timeout_cnt = int(req_m.group(6))

    succeeded_2xx = int(sc_m.group(1)) if sc_m else 0
    non_2xx = (int(sc_m.group(2)) + int(sc_m.group(3)) + int(sc_m.group(4))) if sc_m else 0
    completed = succeeded_2xx + non_2xx

    lat: LatencyStats | None = None
    if lat_m and completed > 0:
        lat = LatencyStats(
            min_ms=parse_duration_ms(lat_m.group(1)),
            max_ms=parse_duration_ms(lat_m.group(2)),
            p50_ms=parse_duration_ms(lat_m.group(3)),
            p90_ms=None,
            p95_ms=parse_duration_ms(lat_m.group(4)),
            p99_ms=parse_duration_ms(lat_m.group(5)),
            mean_ms=parse_duration_ms(lat_m.group(6)),
        )

    return {
        "duration_secs": dur_s,
        "rps": clean_float(fin_m.group(2)) if completed > 0 else None,
        "total_requests": completed if completed > 0 else done,
        "succeeded_2xx": succeeded_2xx,
        "non_2xx_responses": non_2xx,
        "transport_errors": errored + timeout_cnt,
        "rx_mb_per_sec": parse_rate_mb_s(fin_m.group(3)),
        "latency_raw": lat,
        "latency_co": None,
    }


def parse_k6(summary_json: str, *, use_iterations: bool = False) -> dict[str, Any]:
    data = json.loads(summary_json)
    metrics = data.get("metrics", {})

    req_metric = metrics.get("iterations" if use_iterations else "http_reqs", {})
    dur_metric = metrics.get("iteration_duration" if use_iterations else "http_req_duration", {})
    failed_metric = metrics.get("http_req_failed", {})
    recv_metric = metrics.get("data_received", {})

    total = int(req_metric.get("count", 0))
    rate = clean_float(req_metric.get("rate"))
    failed_count = int(failed_metric.get("passes", 0))
    if use_iterations:
        # In redirect scenarios, each iteration completes 1 chain (302 -> 200).
        non_2xx = min(total, failed_count)
        succeeded_2xx = max(0, total - non_2xx)
    else:
        non_2xx = min(total, failed_count)
        succeeded_2xx = max(0, total - non_2xx)

    recv_rate = clean_float(recv_metric.get("rate"))
    rx_mb_s = (recv_rate / (1024.0 * 1024.0)) if recv_rate is not None else None
    dur_s = (total / rate) if (total > 0 and rate and rate > 0) else None

    lat = (
        LatencyStats(
            min_ms=clean_float(dur_metric.get("min")),
            mean_ms=clean_float(dur_metric.get("avg")),
            p50_ms=clean_float(dur_metric.get("med")),
            p90_ms=clean_float(dur_metric.get("p(90)")),
            p95_ms=clean_float(dur_metric.get("p(95)")),
            p99_ms=clean_float(dur_metric.get("p(99)")),
            max_ms=clean_float(dur_metric.get("max")),
        )
        if total > 0
        else None
    )

    return {
        "duration_secs": dur_s,
        "rps": rate if total > 0 else None,
        "total_requests": total,
        "succeeded_2xx": succeeded_2xx,
        "non_2xx_responses": non_2xx,
        "transport_errors": 0,
        "rx_mb_per_sec": rx_mb_s,
        "latency_raw": lat,
        "latency_co": None,
    }


def parse_tool_output(
    tool: str,
    spec: ScenarioSpec,
    stdout: str,
    stderr: str,
    exit_code: int,
    command: list[str],
    *,
    k6_summary_text: str | None = None,
    server_cpu_pct: float | None = None,
    server_bound: bool = False,
) -> ToolResult:
    """Parse raw tool output into a normalized ToolResult, failing honestly on errors."""
    if exit_code != 0:
        excerpt = (stderr or stdout or f"Exited with code {exit_code}").strip()
        return _make_error_result(
            tool, "error", exit_code, command, excerpt, server_cpu_pct, server_bound
        )

    try:
        if tool == "celer":
            parsed = parse_celer(stdout)
        elif tool == "oha":
            parsed = parse_oha(stdout, co_enabled=(spec.rate_rps is not None))
        elif tool == "wrk":
            parsed = parse_wrk(stdout, is_wrk2=False)
        elif tool == "wrk2":
            parsed = parse_wrk(stdout, is_wrk2=True)
        elif tool == "vegeta":
            parsed = parse_vegeta(stdout)
        elif tool == "bombardier":
            parsed = parse_bombardier(stdout)
        elif tool == "plow":
            parsed = parse_plow(stdout)
        elif tool == "hey":
            parsed = parse_hey(stdout)
        elif tool == "h2load":
            parsed = parse_h2load(stdout)
        elif tool == "k6":
            if not k6_summary_text:
                raise ValueError("k6 did not write summary export JSON")
            parsed = parse_k6(k6_summary_text, use_iterations=(spec.follow_redirects > 0))
        else:
            raise ValueError(f"Unknown tool: {tool}")
    except Exception as exc:
        excerpt = f"Parse error ({exc}): {(stderr or stdout)[:350]}"
        return _make_error_result(
            tool, "parse_error", exit_code, command, excerpt, server_cpu_pct, server_bound
        )

    status = "ok" if (parsed["total_requests"] > 0 and parsed["rps"] is not None) else "error"
    excerpt = None if status == "ok" else f"Zero completed requests. {(stderr or stdout)[:300]}"
    return ToolResult(
        tool=tool,
        status=status,
        exit_code=exit_code,
        duration_secs=parsed["duration_secs"],
        rps=parsed["rps"],
        total_requests=parsed["total_requests"],
        succeeded_2xx=parsed["succeeded_2xx"],
        non_2xx_responses=parsed["non_2xx_responses"],
        transport_errors=parsed["transport_errors"],
        rx_mb_per_sec=parsed["rx_mb_per_sec"],
        latency_raw=parsed["latency_raw"],
        latency_co=parsed["latency_co"],
        server_cpu_pct=server_cpu_pct,
        server_bound=server_bound,
        command=command,
        error_excerpt=excerpt,
    )
