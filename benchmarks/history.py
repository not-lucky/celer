"""Historic benchmark run persistence (single source of truth, atomic writes)."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from benchmarks.schema import BenchmarkRun, dump_json

RUN_ID_RE = re.compile(r"^[0-9A-Za-z_-]+$")


def validate_run_id(run_id: str) -> str:
    """Validate run_id strictly against path traversal or unsafe characters."""
    if not RUN_ID_RE.match(run_id):
        raise ValueError(f"Invalid run_id {run_id!r}: must match {RUN_ID_RE.pattern}")
    return run_id


def run_file_path(history_dir: Path, run_id: str) -> Path:
    """Return validated path for a historic run JSON file."""
    safe_id = validate_run_id(run_id)
    return history_dir / f"run-{safe_id}.json"


def save_run(history_dir: Path, run: BenchmarkRun) -> Path:
    """Atomically persist a BenchmarkRun as benchmarks/history/run-<run_id>.json."""
    history_dir.mkdir(parents=True, exist_ok=True)
    target = run_file_path(history_dir, run.run_id)
    payload = dump_json(run, indent=2) + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=".run-", suffix=".tmp", dir=str(history_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return target


def load_history(history_dir: Path, *, limit: int | None = None) -> list[dict[str, Any]]:
    """Scan benchmarks/history/run-*.json and return parsed dicts sorted oldest->newest."""
    if not history_dir.exists():
        return []
    runs: list[dict[str, Any]] = []
    for path in sorted(history_dir.glob("run-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        runs.append(data)
    runs.sort(key=lambda r: (str(r.get("timestamp_utc", "")), str(r.get("run_id", ""))))
    if limit is not None and len(runs) > limit:
        return runs[-limit:]
    return runs
