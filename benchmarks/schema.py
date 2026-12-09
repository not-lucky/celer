"""Shared data contracts, unit normalization, and strict JSON serialization."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = 1

_DURATION_RE = re.compile(
    r"^\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)\s*(ns|us|µs|μs|ms|s|secs?|m|h)\s*$",
    re.IGNORECASE,
)
_RATE_RE = re.compile(
    r"^\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)\s*([kKmMgGtT]?i?[bB])(?:/s)?\s*$"
)
_SI_RE = re.compile(
    r"^\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)\s*([kKmMgGtT])?\s*$"
)


def clean_float(value: Any) -> float | None:
    """Convert numeric value to finite float, or None for missing/NaN/Inf."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        stripped = value.strip().lower()
        if stripped in ("", "nan", "-nan", "+nan", "inf", "-inf", "+inf", "n/a", "null"):
            return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def parse_duration_ms(raw: str | None) -> float | None:
    """Parse duration string (e.g. '93.98us', '1.24ms', '0.0042 secs', '1m') into ms."""
    if raw is None:
        return None
    text = raw.strip()
    if not text or text.lower() in ("nan", "-nan", "inf", "-inf", "n/a"):
        return None
    match = _DURATION_RE.match(text)
    if not match:
        return None
    val = clean_float(match.group(1))
    if val is None:
        return None
    unit = match.group(2).lower()
    if unit == "ns":
        return val / 1_000_000.0
    if unit in ("us", "µs", "μs"):
        return val / 1_000.0
    if unit == "ms":
        return val
    if unit in ("s", "sec", "secs"):
        return val * 1_000.0
    if unit == "m":
        return val * 60_000.0
    if unit == "h":
        return val * 3_600_000.0
    return None


def parse_rate_mb_s(raw: str | None) -> float | None:
    """Parse throughput string (e.g. '6.445MB/s', '38.05KB', '1.05GB/s') into MiB/s."""
    if raw is None:
        return None
    match = _RATE_RE.match(raw.strip())
    if not match:
        return None
    val = clean_float(match.group(1))
    if val is None:
        return None
    unit = match.group(2).lower()
    if unit == "b":
        return val / (1024.0 * 1024.0)
    if unit in ("kb", "kib"):
        return val / 1024.0
    if unit in ("mb", "mib"):
        return val
    if unit in ("gb", "gib"):
        return val * 1024.0
    if unit in ("tb", "tib"):
        return val * 1024.0 * 1024.0
    return None


def parse_si_float(raw: str | None) -> float | None:
    """Parse SI-suffixed number (e.g. '94.15k', '1.2M') into a float."""
    if raw is None:
        return None
    match = _SI_RE.match(raw.strip())
    if not match:
        return None
    val = clean_float(match.group(1))
    if val is None:
        return None
    suffix = (match.group(2) or "").lower()
    scale = {"": 1.0, "k": 1e3, "m": 1e6, "g": 1e9, "t": 1e12}[suffix]
    return val * scale


@dataclass(frozen=True)
class LatencyStats:
    min_ms: float | None = None
    mean_ms: float | None = None
    p50_ms: float | None = None
    p90_ms: float | None = None
    p95_ms: float | None = None
    p99_ms: float | None = None
    max_ms: float | None = None


@dataclass(frozen=True)
class ToolResult:
    tool: str
    status: str  # "ok" | "error" | "timeout" | "parse_error"
    exit_code: int | None
    duration_secs: float | None
    rps: float | None
    total_requests: int
    succeeded_2xx: int
    non_2xx_responses: int
    transport_errors: int
    rx_mb_per_sec: float | None
    latency_raw: LatencyStats | None
    latency_co: LatencyStats | None
    server_cpu_pct: float | None
    server_bound: bool
    command: list[str]
    error_excerpt: str | None = None


@dataclass(frozen=True)
class ScenarioResult:
    scenario_id: str
    name: str
    category: str
    description: str
    fingerprint: str
    duration_secs: int
    concurrency: int
    rate_rps: int | None
    protocol: str
    tool_order: list[str]
    results: list[ToolResult]


@dataclass(frozen=True)
class HostInfo:
    cpu_model: str
    cpu_cores: int
    ram_gb: float
    os_release: str
    kernel: str
    server_cores: str
    client_cores: str
    client_threads: int
    ip_local_port_range: str
    tcp_max_tw_buckets: str
    git_commit: str | None
    git_dirty: bool | None


@dataclass(frozen=True)
class BenchmarkRun:
    schema_version: int
    run_id: str
    timestamp_utc: str
    status: str  # "complete" | "partial"
    suite_duration_secs: float
    host: HostInfo
    tool_versions: dict[str, str]
    scenarios: list[ScenarioResult] = field(default_factory=list)


def compute_scenario_fingerprint(config: dict[str, Any]) -> str:
    """Compute stable short SHA-256 fingerprint for scenario config comparability."""
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def to_json_dict(obj: Any) -> Any:
    """Convert dataclass tree to JSON-safe dicts/lists."""
    return dataclasses.asdict(obj)


def dump_json(obj: Any, *, indent: int | None = 2) -> str:
    """Serialize dataclass or dict strictly rejecting NaN/Infinity."""
    data = dataclasses.asdict(obj) if dataclasses.is_dataclass(obj) else obj
    return json.dumps(data, indent=indent, allow_nan=False)
