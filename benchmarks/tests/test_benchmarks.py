"""Deterministic unit tests covering parsers (real Phase-0 fixtures), schema, history, and HTML."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from benchmarks.history import load_history, save_run, validate_run_id
from benchmarks.report import render_html_report
from benchmarks.scenarios import ScenarioSpec, build_scenarios, validate_scenarios
from benchmarks.schema import (
    SCHEMA_VERSION,
    BenchmarkRun,
    HostInfo,
    LatencyStats,
    ScenarioResult,
    ToolResult,
    clean_float,
    dump_json,
    parse_duration_ms,
    parse_rate_mb_s,
    parse_si_float,
    to_json_dict,
)
from benchmarks.tools import (
    parse_bombardier,
    parse_celer,
    parse_h2load,
    parse_hey,
    parse_k6,
    parse_oha,
    parse_plow,
    parse_tool_output,
    parse_vegeta,
    parse_wrk,
)

# Real captured outputs from Phase-0 runs against celer server (locked nixpkgs binaries)

CELER_FIXTURE = json.dumps(
    {
        "schema_version": 1,
        "throughput": {
            "duration_secs": 1.0017,
            "total_completed": 85761,
            "rps_mean": 85615.4,
            "rx_mb_per_sec": 6.38,
        },
        "latency": {
            "raw": {
                "count": 85761,
                "min_ms": 0.012,
                "mean_ms": 0.091,
                "p50_ms": 0.072,
                "p90_ms": 0.145,
                "p95_ms": 0.190,
                "p99_ms": 0.410,
                "max_ms": 2.95,
            },
            "co_corrected": None,
        },
        "status_codes": {"200": 80000, "500": 5761},
        "errors": {"timeout": 2, "cancelled_on_drain": 5},
    }
)

OHA_FIXTURE = json.dumps(
    {
        "summary": {
            "successRate": 1.0,
            "total": 1.001992509,
            "slowest": 0.003712389,
            "fastest": 9.594e-06,
            "average": 0.00011167569,
            "requestsPerSec": 70915.7,
            "sizePerSec": 212726.14,
        },
        "latencyPercentiles": {
            "p50": 8.9877e-05,
            "p90": 0.000209693,
            "p95": 0.000252728,
            "p99": 0.000345173,
        },
        "statusCodeDistribution": {"200": 71050},
        "errorDistribution": {"aborted due to deadline": 7},
    }
)

WRK_FIXTURE = """\
Running 1s test @ http://127.0.0.1:18089/
  1 threads and 8 connections
Requests/sec:  93418.93
Transfer/sec:      6.95MB

__WRK_JSON__{"requests":93506,"duration_us":1000932,"bytes":7293468,"err_connect":0,"err_read":0,"err_write":0,"err_status":0,"err_timeout":0,"min_us":8.000,"mean_us":93.978,"max_us":3040.000,"p50_us":50.000,"p90_us":116.000,"p95_us":214.000,"p99_us":1076.000}
"""

WRK2_FIXTURE = """\
Running 12s test @ http://127.0.0.1:18089/
  Latency Distribution (HdrHistogram - Recorded Latency)
 50.000%  702.00us
 99.000%    1.83ms
----------------------------------------------------------

  Latency Distribution (HdrHistogram - Uncorrected Latency (measured without taking delayed starts into account))
 50.000%   45.00us
 90.000%   55.00us
 99.000%   77.00us
100.000%  787.00us

  Detailed Percentile spectrum:
       Value   Percentile   TotalCount 1/(1-Percentile)

       0.011     0.000000            1         1.00
       0.045     0.500000          494         2.00
       0.055     0.900000          889        10.00
       0.062     0.950000          933        20.00
       0.078     0.990625          971       106.67
       0.787     1.000000          979          inf
#[Mean    =        0.047, StdDeviation   =        0.036]
#[Max     =        0.787, Total count    =          979]
----------------------------------------------------------
  5995 requests in 12.00s, 456.65KB read
Requests/sec:    499.58

__WRK_JSON__{"requests":5995,"duration_us":12000159,"bytes":467610,"err_connect":0,"err_read":0,"err_write":0,"err_status":0,"err_timeout":0,"min_us":52.000,"mean_us":757.531,"max_us":1945.000,"p50_us":702.000,"p90_us":1453.000,"p95_us":1655.000,"p99_us":1827.000}
"""

VEGETA_FIXTURE = json.dumps(
    {
        "latencies": {
            "mean": 113256,
            "50th": 102728,
            "90th": 158628,
            "95th": 172462,
            "99th": 241813,
            "max": 1439191,
            "min": 48429,
        },
        "bytes_in": {"total": 1500},
        "duration": 998643042,
        "requests": 500,
        "throughput": 500.64,
        "status_codes": {"200": 495, "0": 5},
    }
)

BOMBARDIER_FIXTURE = json.dumps(
    {
        "result": {
            "bytesRead": 8563308,
            "timeTakenSeconds": 1.00044,
            "req1xx": 0,
            "req2xx": 109786,
            "req3xx": 0,
            "req4xx": 0,
            "req5xx": 0,
            "others": 0,
            "latency": {
                "mean": 71.54,
                "max": 6239,
                "percentiles": {"50": 53, "90": 103, "95": 125, "99": 266},
            },
            "rps": {"mean": 109793.4},
        }
    }
)

PLOW_FIXTURE = json.dumps(
    {
        "Summary": {
            "Elapsed": "1s",
            "Count": 86650,
            "Counts": {"2xx": 86650},
            "RPS": 86638.722,
            "Reads": "6.445MB/s",
        },
        "Statistics": {"Latency": {"Min": "7µs", "Mean": "91µs", "Max": "4.496ms"}},
        "Percentiles": {"P50": "60µs", "P90": "148µs", "P95": "194µs", "P99": "732µs"},
    }
)

HEY_FIXTURE = """\
Summary:
  Total:\t1.0018 secs
  Slowest:\t0.0042 secs
  Fastest:\t0.0000 secs
  Average:\t0.0002 secs
  Requests/sec:\t40805.8055
  Total data:\t122640 bytes

Latency distribution:
  50% in 0.0002 secs
  90% in 0.0003 secs
  95% in 0.0003 secs
  99% in 0.0004 secs

Status code distribution:
  [200]\t40880 responses
"""

H2LOAD_FIXTURE = """\
finished in 1.00s, 85243.00 req/s, 6.34MB/s
requests: 85243 total, 85251 started, 85243 done, 85243 succeeded, 0 failed, 0 errored, 0 timeout
status codes: 85243 2xx, 0 3xx, 0 4xx, 0 5xx
                 min         max         median      p95         p99         mean        sd         +/- sd
request     :        9us      2.31ms        89us       136us       210us        93us        55us    96.31%
"""

K6_FIXTURE = json.dumps(
    {
        "metrics": {
            "http_reqs": {"count": 39898, "rate": 39893.2},
            "http_req_failed": {"passes": 0, "fails": 39898, "value": 0},
            "http_req_duration": {
                "min": 0.014,
                "med": 0.139,
                "avg": 0.185,
                "p(90)": 0.314,
                "p(95)": 0.438,
                "p(99)": 1.245,
                "max": 6.731,
            },
            "iterations": {"count": 19949, "rate": 19946.6},
            "iteration_duration": {
                "min": 0.025,
                "med": 0.280,
                "avg": 0.360,
                "p(90)": 0.620,
                "p(95)": 0.870,
                "p(99)": 2.410,
                "max": 9.100,
            },
            "data_received": {"count": 3112044, "rate": 3111669.7},
        }
    }
)


class _SimpleHtmlValidator(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.external_urls: list[str] = []
        self.in_json_script = False
        self.json_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        attr_dict = dict(attrs)
        if tag == "script" and attr_dict.get("id") == "bench-history":
            self.in_json_script = True
        for attr in ("src", "href"):
            val = attr_dict.get(attr) or ""
            if val.startswith(("http://", "https://", "//")):
                self.external_urls.append(val)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self.in_json_script:
            self.in_json_script = False

    def handle_data(self, data: str) -> None:
        if self.in_json_script:
            self.json_chunks.append(data)


class TestSchemaAndUnits(unittest.TestCase):
    def test_unit_parsers(self) -> None:
        self.assertAlmostEqual(parse_duration_ms("93.98us") or 0.0, 0.09398, places=5)
        self.assertAlmostEqual(parse_duration_ms("7µs") or 0.0, 0.007, places=5)
        self.assertAlmostEqual(parse_duration_ms("1.24ms") or 0.0, 1.24, places=5)
        self.assertAlmostEqual(parse_duration_ms("0.0042 secs") or 0.0, 4.2, places=5)
        self.assertAlmostEqual(parse_duration_ms("1m") or 0.0, 60_000.0, places=3)
        self.assertIsNone(parse_duration_ms("-nan"))
        self.assertIsNone(clean_float(float("nan")))
        self.assertIsNone(clean_float(float("inf")))
        self.assertAlmostEqual(parse_rate_mb_s("6.445MB/s") or 0.0, 6.445, places=3)
        self.assertAlmostEqual(parse_rate_mb_s("1024KB/s") or 0.0, 1.0, places=3)
        self.assertAlmostEqual(parse_si_float("94.15k") or 0.0, 94150.0, places=1)

    def test_dump_json_rejects_nan(self) -> None:
        with self.assertRaises(ValueError):
            dump_json({"bad": float("nan")})


class TestScenarioValidation(unittest.TestCase):
    def test_builtin_scenarios_valid(self) -> None:
        scenarios = build_scenarios()
        self.assertEqual(len(scenarios), 20)
        for sc in scenarios:
            self.assertIn("celer", sc.tools)
            self.assertGreaterEqual(len(set(sc.tools)), 2)
            self.assertGreater(sc.duration_secs, 0)
        # h1_no_keepalive must run last
        self.assertEqual(scenarios[-1].scenario_id, "h1_no_keepalive")

    def test_single_tool_rejected(self) -> None:
        bad = [
            ScenarioSpec(
                scenario_id="solo",
                name="Solo",
                category="Test",
                description="Invalid solo scenario",
                path="/",
                tools=("celer",),
                duration_secs=2,
                concurrency=8,
            )
        ]
        with self.assertRaises(ValueError):
            validate_scenarios(bad)


class TestToolParsers(unittest.TestCase):
    def test_parse_celer(self) -> None:
        r = parse_celer(CELER_FIXTURE)
        self.assertAlmostEqual(r["rps"], 85615.4)
        self.assertEqual(r["succeeded_2xx"], 80000)
        self.assertEqual(r["non_2xx_responses"], 5761)
        # cancelled_on_drain is excluded from transport_errors
        self.assertEqual(r["transport_errors"], 2)
        self.assertAlmostEqual(r["latency_raw"].p99_ms, 0.410)

    def test_parse_oha_raw_vs_co(self) -> None:
        raw = parse_oha(OHA_FIXTURE, co_enabled=False)
        self.assertIsNotNone(raw["latency_raw"])
        self.assertIsNone(raw["latency_co"])
        self.assertEqual(raw["transport_errors"], 0)  # deadline abort excluded
        self.assertAlmostEqual(raw["latency_raw"].p99_ms, 0.345173, places=5)

        co = parse_oha(OHA_FIXTURE, co_enabled=True)
        self.assertIsNone(co["latency_raw"])
        self.assertIsNotNone(co["latency_co"])

    def test_parse_wrk_and_wrk2_separation(self) -> None:
        w = parse_wrk(WRK_FIXTURE, is_wrk2=False)
        self.assertIsNotNone(w["latency_raw"])
        self.assertIsNone(w["latency_co"])
        self.assertAlmostEqual(w["latency_raw"].p95_ms, 0.214, places=3)

        w2 = parse_wrk(WRK2_FIXTURE, is_wrk2=True)
        # done.lua -> latency_co; --u_latency HDR -> latency_raw
        self.assertAlmostEqual(w2["latency_co"].p99_ms, 1.827, places=3)
        self.assertAlmostEqual(w2["latency_raw"].p50_ms, 0.045, places=3)
        self.assertAlmostEqual(w2["latency_raw"].p95_ms, 0.062, places=3)
        self.assertAlmostEqual(w2["latency_raw"].p99_ms, 0.077, places=3)

    def test_parse_vegeta(self) -> None:
        v = parse_vegeta(VEGETA_FIXTURE)
        self.assertEqual(v["succeeded_2xx"], 495)
        self.assertEqual(v["transport_errors"], 5)
        self.assertAlmostEqual(v["latency_raw"].p99_ms, 0.241813, places=5)

    def test_parse_bombardier(self) -> None:
        b = parse_bombardier(BOMBARDIER_FIXTURE)
        self.assertEqual(b["succeeded_2xx"], 109786)
        self.assertAlmostEqual(b["latency_raw"].p99_ms, 0.266, places=3)

    def test_parse_plow(self) -> None:
        p = parse_plow(PLOW_FIXTURE)
        self.assertEqual(p["succeeded_2xx"], 86650)
        self.assertAlmostEqual(p["latency_raw"].p99_ms, 0.732, places=3)
        self.assertAlmostEqual(p["rx_mb_per_sec"], 6.445, places=3)

    def test_parse_hey(self) -> None:
        h = parse_hey(HEY_FIXTURE)
        self.assertEqual(h["succeeded_2xx"], 40880)
        self.assertAlmostEqual(h["latency_raw"].p99_ms, 0.4, places=3)

    def test_parse_h2load(self) -> None:
        h2 = parse_h2load(H2LOAD_FIXTURE)
        self.assertAlmostEqual(h2["rps"], 85243.0)
        self.assertAlmostEqual(h2["latency_raw"].p50_ms, 0.089, places=4)
        self.assertAlmostEqual(h2["latency_raw"].p95_ms, 0.136, places=4)
        self.assertAlmostEqual(h2["latency_raw"].p99_ms, 0.210, places=4)

    def test_parse_k6_standard_and_redirect_parity(self) -> None:
        k_std = parse_k6(K6_FIXTURE, use_iterations=False)
        self.assertEqual(k_std["total_requests"], 39898)
        self.assertAlmostEqual(k_std["latency_raw"].p99_ms, 1.245)

        k_redir = parse_k6(K6_FIXTURE, use_iterations=True)
        self.assertEqual(k_redir["total_requests"], 19949)
        self.assertAlmostEqual(k_redir["latency_raw"].p99_ms, 2.410)

    def test_failure_paths(self) -> None:
        spec = build_scenarios()[0]
        # Non-zero exit code
        err = parse_tool_output("celer", spec, "", "boom", 1, ["celer"])
        self.assertEqual(err.status, "error")
        self.assertIsNone(err.rps)
        # Malformed output -> parse_error
        bad = parse_tool_output("celer", spec, "not-json", "", 0, ["celer"])
        self.assertEqual(bad.status, "parse_error")
        self.assertIsNone(bad.rps)


class TestHistoryAndHtmlSafety(unittest.TestCase):
    def _sample_run(self, run_id: str, xss_payload: str = "") -> BenchmarkRun:
        host = HostInfo(
            cpu_model=f"Xeon {xss_payload}",
            cpu_cores=2,
            ram_gb=7.8,
            os_release="Linux",
            kernel="6.12",
            server_cores="0",
            client_cores="1",
            client_threads=1,
            ip_local_port_range="32768 60999",
            tcp_max_tw_buckets="32768",
            git_commit="abc1234",
            git_dirty=False,
        )
        res_celer = ToolResult(
            tool="celer",
            status="ok",
            exit_code=0,
            duration_secs=2.0,
            rps=50000.0,
            total_requests=100000,
            succeeded_2xx=100000,
            non_2xx_responses=0,
            transport_errors=0,
            rx_mb_per_sec=3.8,
            latency_raw=LatencyStats(0.01, 0.1, 0.08, 0.15, 0.2, 0.4, 2.0),
            latency_co=None,
            server_cpu_pct=45.0,
            server_bound=False,
            command=["celer", xss_payload],
            error_excerpt=None,
        )
        res_oha = ToolResult(
            tool="oha",
            status="ok",
            exit_code=0,
            duration_secs=2.0,
            rps=60000.0,
            total_requests=120000,
            succeeded_2xx=120000,
            non_2xx_responses=0,
            transport_errors=0,
            rx_mb_per_sec=4.5,
            latency_raw=LatencyStats(0.01, 0.09, 0.07, 0.14, 0.18, 0.35, 1.8),
            latency_co=None,
            server_cpu_pct=50.0,
            server_bound=False,
            command=["oha"],
            error_excerpt=None,
        )
        sc = ScenarioResult(
            scenario_id="h1_get_c64",
            name="HTTP/1.1 GET (c=64)",
            category="Throughput",
            description="Test scenario",
            fingerprint="deadbeef12345678",
            duration_secs=2,
            concurrency=64,
            rate_rps=None,
            protocol="http1.1",
            tool_order=["celer", "oha"],
            results=[res_celer, res_oha],
        )
        return BenchmarkRun(
            schema_version=SCHEMA_VERSION,
            run_id=run_id,
            timestamp_utc="2026-12-03T06:00:00Z",
            status="complete",
            suite_duration_secs=12.5,
            host=host,
            tool_versions={"celer": "0.1.0", "oha": "1.17.0"},
            scenarios=[sc],
        )

    def test_run_id_validation(self) -> None:
        self.assertEqual(validate_run_id("20261203T060000Z-abc123"), "20261203T060000Z-abc123")
        for bad in ("../escape", "a/b", "run;rm", "", "a b"):
            with self.assertRaises(ValueError):
                validate_run_id(bad)

    def test_history_roundtrip_and_xss_escaping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hdir = Path(td)
            xss = "</script><img src=x onerror=alert(1)>"
            run1 = self._sample_run("20261203T060000Z-r1", xss_payload=xss)
            saved = save_run(hdir, run1)
            self.assertTrue(saved.is_file())
            loaded = load_history(hdir)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["run_id"], "20261203T060000Z-r1")

            html_doc = render_html_report(to_json_dict(run1), loaded)
            # Raw </script><img must NEVER appear unescaped
            self.assertNotIn("<img src=x", html_doc)
            self.assertEqual(html_doc.count("</script>"), 2)  # exactly 2 closing script tags

            parser = _SimpleHtmlValidator()
            parser.feed(html_doc)
            self.assertEqual(parser.external_urls, [])
            self.assertEqual([u for u in re.findall(r"https?://[^\s\"'<>]+", html_doc) if u != "http://www.w3.org/2000/svg"], [])
            embedded = json.loads("".join(parser.json_chunks))
            self.assertEqual(len(embedded), 1)


if __name__ == "__main__":
    unittest.main()
