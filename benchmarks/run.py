"""Benchmark suite orchestrator: core pinning, celer server lifecycle, execution, history, HTML."""

from __future__ import annotations

import datetime as dt
import os
import platform
import resource
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from benchmarks.history import load_history, save_run
from benchmarks.report import write_html_report
from benchmarks.scenarios import (
    RunFixtures,
    ScenarioSpec,
    build_scenarios,
    create_fixtures,
    deterministic_tool_order,
)
from benchmarks.schema import (
    SCHEMA_VERSION,
    BenchmarkRun,
    HostInfo,
    ScenarioResult,
    ToolResult,
    to_json_dict,
)
from benchmarks.tools import build_invocation, parse_tool_output, probe_all_versions

GLOBAL_DEADLINE_SECS = 540.0  # 9 minutes (strictly under 10-minute ceiling)
REPO_ROOT = Path(__file__).resolve().parent.parent
HISTORY_DIR = REPO_ROOT / "benchmarks" / "history"
REPORT_PATH = REPO_ROOT / "benchmarks" / "report.html"


def resolve_celer_binary() -> Path:
    """Locate pre-built release celer binary from CARGO_TARGET_DIR or target/release."""
    candidates: list[Path] = []
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        candidates.append(Path(cargo_target) / "release" / "celer")
    candidates.append(Path.home() / ".cache" / "celer-target" / "release" / "celer")
    candidates.append(REPO_ROOT / "target" / "release" / "celer")
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return path
    raise FileNotFoundError(
        "Release binary 'celer' not found. Build it first with:\n"
        "  CARGO_TARGET_DIR=$HOME/.cache/celer-target cargo build --release -p celer-cli"
    )


def raise_nofile_limit() -> None:
    """Raise soft RLIMIT_NOFILE up to 65536 (bounded by hard limit)."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = min(65536, hard) if hard != resource.RLIM_INFINITY else 65536
    if soft < target:
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))


def _read_sysctl(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def _compute_core_split() -> tuple[str, str, int, int]:
    """Return (server_cores, client_cores, server_threads, client_threads)."""
    cores = os.cpu_count() or 1
    if cores >= 4:
        half = cores // 2
        return f"0-{half - 1}", f"{half}-{cores - 1}", half, cores - half
    if cores >= 2:
        return "0", "1", 1, 1
    return "0", "0", 1, 1


def _collect_host_info(server_cores: str, client_cores: str, client_threads: int) -> HostInfo:
    cpu_model = platform.processor() or "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass

    ram_gb = 0.0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                ram_gb = round(kb / (1024.0 * 1024.0), 1)
                break
    except OSError:
        pass

    git_commit: str | None = None
    git_dirty: bool | None = None
    try:
        sha = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if sha.returncode == 0 and sha.stdout.strip():
            git_commit = sha.stdout.strip()
            st = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            git_dirty = bool(st.stdout.strip()) if st.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        pass

    return HostInfo(
        cpu_model=cpu_model,
        cpu_cores=os.cpu_count() or 1,
        ram_gb=ram_gb,
        os_release=platform.platform(),
        kernel=platform.release(),
        server_cores=server_cores,
        client_cores=client_cores,
        client_threads=client_threads,
        ip_local_port_range=_read_sysctl("/proc/sys/net/ipv4/ip_local_port_range"),
        tcp_max_tw_buckets=_read_sysctl("/proc/sys/net/ipv4/tcp_max_tw_buckets"),
        git_commit=git_commit,
        git_dirty=git_dirty,
    )


def _kill_process_group(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        return
    try:
        proc.wait(timeout=2.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _read_proc_cpu_secs(pid: int) -> float | None:
    """Read process user+sys CPU seconds from /proc/<pid>/stat."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        # Fields after the closing ')' of comm
        rest = stat.rsplit(")", 1)[1].split()
        utime = int(rest[11])
        stime = int(rest[12])
        clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        return (utime + stime) / float(clk_tck)
    except (OSError, IndexError, ValueError, KeyError):
        return None


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def generate_ephemeral_tls_certs(cert_dir: Path) -> tuple[Path, Path, Path]:
    """Generate ephemeral local CA + IP:127.0.0.1/DNS:localhost SAN server cert via openssl."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_key = cert_dir / "ca.key"
    ca_pem = cert_dir / "ca.pem"
    srv_key = cert_dir / "srv.key"
    srv_csr = cert_dir / "srv.csr"
    srv_pem = cert_dir / "srv.pem"
    ext_cnf = cert_dir / "ext.cnf"
    ext_cnf.write_text(
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_pem),
            "-days", "1", "-subj", "/CN=CelerBenchCA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        shell=False, check=True, capture_output=True, timeout=10,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=127.0.0.1",
        ],
        shell=False, check=True, capture_output=True, timeout=10,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_pem), "-days", "1", "-extfile", str(ext_cnf),
        ],
        shell=False, check=True, capture_output=True, timeout=10,
    )
    return ca_pem, srv_pem, srv_key


class CelerTargetServer:
    """Managed celer server process with nonce health check and clean process-group teardown."""

    def __init__(
        self,
        celer_bin: Path,
        log_dir: Path,
        server_cores: str,
        server_threads: int,
        use_taskset: bool,
        *,
        tls_cert: Path | None = None,
        tls_key: Path | None = None,
        ca_cert: Path | None = None,
    ) -> None:
        self.celer_bin = celer_bin
        self.log_dir = log_dir
        self.server_cores = server_cores
        self.server_threads = server_threads
        self.use_taskset = use_taskset
        self.tls_cert = tls_cert
        self.tls_key = tls_key
        self.ca_cert = ca_cert
        self.proc: subprocess.Popen[bytes] | None = None
        self.log_fh: Any = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        scheme = "https" if self.tls_cert is not None else "http"
        return f"{scheme}://127.0.0.1:{self.port}"

    def start(self) -> None:
        last_err = "unknown"
        ssl_ctx = (
            ssl.create_default_context(cafile=str(self.ca_cert))
            if self.ca_cert is not None
            else None
        )
        for attempt in range(3):
            port = _find_free_port()
            nonce = uuid.uuid4().hex[:12]
            log_path = self.log_dir / f"celer_server_{port}_{attempt}.log"
            self.log_fh = log_path.open("wb")
            argv = [str(self.celer_bin), "server", "--listen", f"127.0.0.1:{port}"]
            if self.tls_cert is not None and self.tls_key is not None:
                argv += ["--tls-cert", str(self.tls_cert), "--tls-key", str(self.tls_key)]
            if self.use_taskset:
                argv = ["taskset", "-c", self.server_cores] + argv
            env = dict(os.environ)
            env["TOKIO_WORKER_THREADS"] = str(self.server_threads)
            self.proc = subprocess.Popen(
                argv,
                shell=False,
                stdout=self.log_fh,
                stderr=subprocess.STDOUT,
                env=env,
                start_new_session=True,
            )
            scheme = "https" if self.tls_cert is not None else "http"
            deadline = time.monotonic() + 5.0
            ready = False
            while time.monotonic() < deadline:
                if self.proc.poll() is not None:
                    last_err = f"celer server exited early with code {self.proc.returncode}"
                    break
                try:
                    req = urllib.request.Request(
                        f"{scheme}://127.0.0.1:{port}/?header=X-Bench-Nonce:{nonce}"
                    )
                    with urllib.request.urlopen(req, timeout=0.5, context=ssl_ctx) as resp:
                        if resp.headers.get("X-Bench-Nonce") == nonce:
                            ready = True
                            break
                except OSError as exc:
                    last_err = str(exc)
                    time.sleep(0.05)
            if ready:
                self.port = port
                return
            self.stop()
        raise RuntimeError(f"Failed to start celer server after 3 attempts: {last_err}")

    def stop(self) -> None:
        _kill_process_group(self.proc)
        self.proc = None
        if self.log_fh is not None:
            try:
                self.log_fh.close()
            except OSError:
                pass
            self.log_fh = None


def _run_single_tool(
    tool: str,
    spec: ScenarioSpec,
    server: CelerTargetServer,
    celer_bin: Path,
    fixtures: RunFixtures,
    isolated_home: Path,
    client_cores: str,
    client_threads: int,
    server_threads: int,
    use_taskset: bool,
) -> ToolResult:
    inv = build_invocation(tool, spec, server.base_url, celer_bin, fixtures, client_threads)
    timeout_s = float(spec.duration_secs) + 8.0

    env = dict(os.environ)
    env.update(inv.env_overrides)
    env["CELER_HOME"] = str(isolated_home / "celer")
    env["XDG_DATA_HOME"] = str(isolated_home / "data")
    env["XDG_CONFIG_HOME"] = str(isolated_home / "config")
    env["XDG_CACHE_HOME"] = str(isolated_home / "cache")

    exec_argv = (["taskset", "-c", client_cores] + inv.argv) if use_taskset else inv.argv
    display_cmd = inv.argv + (["|", *inv.vegeta_report_argv] if inv.vegeta_report_argv else [])

    srv_pid = server.proc.pid if server.proc else None
    cpu_before = _read_proc_cpu_secs(srv_pid) if srv_pid else None
    t0 = time.monotonic()

    stdout = ""
    stderr = ""
    exit_code: int | None = None
    timed_out = False

    if inv.vegeta_report_argv is not None:
        # Two-stage Python Popen pipeline: vegeta attack | vegeta report -type=json
        p_atk: subprocess.Popen[bytes] | None = None
        p_rep: subprocess.Popen[bytes] | None = None
        try:
            p_atk = subprocess.Popen(
                exec_argv,
                shell=False,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
            p_rep = subprocess.Popen(
                inv.vegeta_report_argv,
                shell=False,
                stdin=p_atk.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
            assert p_atk.stdout is not None
            p_atk.stdout.close()
            if p_atk.stdin is not None and inv.stdin_text is not None:
                p_atk.stdin.write(inv.stdin_text.encode("utf-8"))
                p_atk.stdin.close()
            rep_out, rep_err = p_rep.communicate(timeout=timeout_s)
            p_atk.wait(timeout=3.0)
            atk_err = p_atk.stderr.read() if p_atk.stderr else b""
            stdout = rep_out.decode("utf-8", errors="replace")
            stderr = (atk_err + b"\n" + rep_err).decode("utf-8", errors="replace").strip()
            exit_code = p_rep.returncode if p_atk.returncode == 0 else p_atk.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            stderr = f"Timed out after {timeout_s:.1f}s"
        finally:
            _kill_process_group(p_atk)
            _kill_process_group(p_rep)
    else:
        proc: subprocess.Popen[str] | None = None
        try:
            proc = subprocess.Popen(
                exec_argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
            stdout, stderr = proc.communicate(timeout=timeout_s)
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            stderr = f"Timed out after {timeout_s:.1f}s"
        finally:
            _kill_process_group(proc)

    elapsed = max(0.001, time.monotonic() - t0)
    cpu_after = _read_proc_cpu_secs(srv_pid) if srv_pid else None
    server_cpu_pct: float | None = None
    server_bound = False
    if cpu_before is not None and cpu_after is not None:
        server_cpu_pct = round(((cpu_after - cpu_before) / (elapsed * server_threads)) * 100.0, 1)
        server_bound = server_cpu_pct > 90.0

    if timed_out:
        return ToolResult(
            tool=tool,
            status="timeout",
            exit_code=None,
            duration_secs=round(elapsed, 3),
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
            command=display_cmd,
            error_excerpt=stderr[:500],
        )

    k6_summary_text: str | None = None
    if inv.k6_summary_path is not None and inv.k6_summary_path.is_file():
        k6_summary_text = inv.k6_summary_path.read_text(encoding="utf-8")

    return parse_tool_output(
        tool,
        spec,
        stdout,
        stderr,
        exit_code if exit_code is not None else 1,
        display_cmd,
        k6_summary_text=k6_summary_text,
        server_cpu_pct=server_cpu_pct,
        server_bound=server_bound,
    )


def main() -> int:
    raise_nofile_limit()
    celer_bin = resolve_celer_binary()
    server_cores, client_cores, server_threads, client_threads = _compute_core_split()
    use_taskset = shutil.which("taskset") is not None and (os.cpu_count() or 1) >= 2

    host_info = _collect_host_info(server_cores, client_cores, client_threads)
    tool_versions = probe_all_versions(celer_bin)
    scenarios = build_scenarios()

    now_utc = dt.datetime.now(dt.timezone.utc)
    short_tag = host_info.git_commit or uuid.uuid4().hex[:7]
    run_id = f"{now_utc.strftime('%Y%m%dT%H%M%SZ')}-{short_tag}"
    timestamp_utc = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    tmp_base = Path.home() / ".cache" / "tmp"
    tmp_base.mkdir(parents=True, exist_ok=True)

    suite_start = time.monotonic()
    completed_scenarios: list[ScenarioResult] = []
    run_status = "complete"
    shared_server: CelerTargetServer | None = None

    print(
        f"[celer-bench] run_id={run_id} scenarios={len(scenarios)} "
        f"pin(srv={server_cores}, cli={client_cores}, t={client_threads})",
        flush=True,
    )

    with tempfile.TemporaryDirectory(prefix="celer-bench-", dir=str(tmp_base)) as td:
        tmp_dir = Path(td)
        ca_pem, srv_pem, srv_key = generate_ephemeral_tls_certs(tmp_dir / "certs")
        fixtures = create_fixtures(tmp_dir / "fixtures", ca_cert_file=ca_pem)
        isolated_home = tmp_dir / "home"
        log_dir = tmp_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)

        shared_server = CelerTargetServer(
            celer_bin, log_dir, server_cores, server_threads, use_taskset
        )
        tls_server = CelerTargetServer(
            celer_bin,
            log_dir,
            server_cores,
            server_threads,
            use_taskset,
            tls_cert=srv_pem,
            tls_key=srv_key,
            ca_cert=ca_pem,
        )
        try:
            shared_server.start()
            tls_server.start()
            for idx, spec in enumerate(scenarios, start=1):
                elapsed_suite = time.monotonic() - suite_start
                if elapsed_suite >= GLOBAL_DEADLINE_SECS:
                    print(
                        f"[celer-bench] global deadline {GLOBAL_DEADLINE_SECS:.0f}s reached; "
                        f"stopping cleanly with partial results.",
                        file=sys.stderr,
                        flush=True,
                    )
                    run_status = "partial"
                    break

                order = deterministic_tool_order(spec.scenario_id, spec.tools)
                print(
                    f"[{idx}/{len(scenarios)}] {spec.scenario_id} ({spec.duration_secs}s, "
                    f"c={spec.concurrency}, tools={','.join(order)})",
                    flush=True,
                )
                tool_results: list[ToolResult] = []
                for tool in order:
                    if (time.monotonic() - suite_start) >= GLOBAL_DEADLINE_SECS:
                        run_status = "partial"
                        break
                    if spec.fresh_server_per_tool:
                        per_tool_server = CelerTargetServer(
                            celer_bin, log_dir, server_cores, server_threads, use_taskset
                        )
                        try:
                            per_tool_server.start()
                            res = _run_single_tool(
                                tool,
                                spec,
                                per_tool_server,
                                celer_bin,
                                fixtures,
                                isolated_home,
                                client_cores,
                                client_threads,
                                server_threads,
                                use_taskset,
                            )
                        finally:
                            per_tool_server.stop()
                    else:
                        target_srv = tls_server if spec.use_tls else shared_server
                        res = _run_single_tool(
                            tool,
                            spec,
                            target_srv,
                            celer_bin,
                            fixtures,
                            isolated_home,
                            client_cores,
                            client_threads,
                            server_threads,
                            use_taskset,
                        )
                    tool_results.append(res)
                    rps_disp = f"{res.rps:,.1f}" if res.rps is not None else res.status.upper()
                    lat = res.latency_co or res.latency_raw
                    p99_disp = f"{lat.p99_ms:.2f}ms" if (lat and lat.p99_ms is not None) else "n/a"
                    print(f"    - {tool:10s}: {rps_disp:>12s} req/s | p99={p99_disp}", flush=True)

                completed_scenarios.append(
                    ScenarioResult(
                        scenario_id=spec.scenario_id,
                        name=spec.name,
                        category=spec.category,
                        description=spec.description,
                        fingerprint=spec.fingerprint,
                        duration_secs=spec.duration_secs,
                        concurrency=spec.concurrency,
                        rate_rps=spec.rate_rps,
                        protocol=spec.protocol,
                        tool_order=order,
                        results=tool_results,
                    )
                )
        except KeyboardInterrupt:
            print("\n[celer-bench] interrupted; saving partial run.", file=sys.stderr, flush=True)
            run_status = "partial"
        finally:
            if shared_server is not None:
                shared_server.stop()
            tls_server.stop()

    suite_duration = round(time.monotonic() - suite_start, 2)
    run_obj = BenchmarkRun(
        schema_version=SCHEMA_VERSION,
        run_id=run_id,
        timestamp_utc=timestamp_utc,
        status=run_status,
        suite_duration_secs=suite_duration,
        host=host_info,
        tool_versions=tool_versions,
        scenarios=completed_scenarios,
    )
    saved_path = save_run(HISTORY_DIR, run_obj)
    history_runs = load_history(HISTORY_DIR)
    report_path = write_html_report(REPORT_PATH, to_json_dict(run_obj), history_runs)

    print(
        f"[celer-bench] done in {suite_duration:.1f}s ({run_status})\n"
        f"  history: {saved_path}\n"
        f"  report : {report_path}",
        flush=True,
    )
    return 0 if run_status == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
