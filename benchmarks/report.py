"""Self-contained offline HTML5 benchmark report generator with inline SVGs and history trends."""

from __future__ import annotations

import html
import json
import os
import tempfile
from pathlib import Path
from typing import Any

TOOL_COLORS: dict[str, str] = {
    "celer": "#38bdf8",
    "oha": "#a78bfa",
    "wrk": "#34d399",
    "wrk2": "#2dd4bf",
    "vegeta": "#fb923c",
    "bombardier": "#f472b6",
    "plow": "#fbbf24",
    "hey": "#60a5fa",
    "h2load": "#c084fc",
    "k6": "#f87171",
}

MAX_EMBEDDED_HISTORY = 30


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for embedding inside <script type='application/json'>."""
    raw = json.dumps(obj, allow_nan=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _fmt_rps(val: float | None) -> str:
    if val is None:
        return "—"
    if val >= 100_000:
        return f"{val:,.0f}"
    if val >= 1_000:
        return f"{val:,.1f}"
    return f"{val:.1f}"


def _fmt_ms(val: float | None) -> str:
    if val is None:
        return "—"
    if val < 1.0:
        return f"{val:.3f}"
    if val < 100.0:
        return f"{val:.2f}"
    return f"{val:,.1f}"


def _fmt_num(val: int) -> str:
    return f"{val:,}"


def _rank_results_by_rps(results: list[dict[str, Any]]) -> dict[str, int]:
    """Return 1-based RPS rank per tool (only status=='ok' with finite rps are ranked)."""
    ok = [r for r in results if r.get("status") == "ok" and r.get("rps") is not None]
    ok.sort(key=lambda r: float(r["rps"]), reverse=True)
    return {r["tool"]: idx + 1 for idx, r in enumerate(ok)}


def _compute_celer_summary(run: dict[str, Any]) -> dict[str, Any]:
    ranks: list[tuple[int, int]] = []
    wins = 0
    podiums = 0
    last_count = 0
    errors = 0
    for sc in run.get("scenarios", []):
        rank_map = _rank_results_by_rps(sc.get("results", []))
        total_ranked = len(rank_map)
        if "celer" in rank_map and total_ranked > 0:
            r = rank_map["celer"]
            ranks.append((r, total_ranked))
            if r == 1:
                wins += 1
            if r <= 3:
                podiums += 1
            if r == total_ranked and total_ranked > 1:
                last_count += 1
        else:
            errors += 1
    avg_rank = (sum(r for r, _ in ranks) / len(ranks)) if ranks else None
    return {
        "ranked_scenarios": len(ranks),
        "wins": wins,
        "podiums": podiums,
        "last_count": last_count,
        "errors": errors,
        "avg_rank": avg_rank,
    }


def _render_rps_svg(results: list[dict[str, Any]]) -> str:
    rows = sorted(
        results,
        key=lambda r: (
            0 if (r.get("status") == "ok" and r.get("rps") is not None) else 1,
            -(float(r["rps"]) if (r.get("status") == "ok" and r.get("rps") is not None) else -1.0),
            r["tool"],
        ),
    )
    max_rps = max((float(r["rps"]) for r in rows if r.get("status") == "ok" and r.get("rps")), default=1.0)
    bar_h = 26
    gap = 8
    top_pad = 12
    left_pad = 96
    right_pad = 96
    width = 560
    chart_w = width - left_pad - right_pad
    height = top_pad * 2 + len(rows) * (bar_h + gap) - gap

    parts = [
        f'<svg class="chart-svg" viewBox="0 0 {width} {max(height, 60)}" role="img" aria-label="Requests per second comparison">',
    ]
    for i, r in enumerate(rows):
        y = top_pad + i * (bar_h + gap)
        tool = r["tool"]
        color = TOOL_COLORS.get(tool, "#94a3b8")
        is_celer = tool == "celer"
        label_cls = "svg-label celer-label" if is_celer else "svg-label"
        parts.append(
            f'<text x="{left_pad - 10}" y="{y + 17}" text-anchor="end" class="{label_cls}">{_esc(tool)}</text>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y}" width="{chart_w}" height="{bar_h}" rx="4" fill="#0f172a"/>'
        )
        if r.get("status") == "ok" and r.get("rps") is not None:
            rps = float(r["rps"])
            bw = max(2.0, (rps / max_rps) * chart_w)
            stroke = ' stroke="#e0f2fe" stroke-width="1.5"' if is_celer else ""
            parts.append(
                f'<rect x="{left_pad}" y="{y}" width="{bw:.1f}" height="{bar_h}" rx="4" fill="{color}"{stroke}/>'
            )
            parts.append(
                f'<text x="{left_pad + chart_w + 8}" y="{y + 17}" class="svg-val">{_esc(_fmt_rps(rps))}</text>'
            )
        else:
            status_lbl = str(r.get("status", "error")).upper()
            parts.append(
                f'<text x="{left_pad + 8}" y="{y + 17}" class="svg-err">{_esc(status_lbl)}</text>'
            )
    parts.append("</svg>")
    return "\n".join(parts)


def _render_latency_svg(results: list[dict[str, Any]], field_key: str, title: str) -> str:
    rows: list[tuple[str, dict[str, Any]]] = []
    for r in results:
        if r.get("status") != "ok":
            continue
        lat = r.get(field_key)
        if lat and any(lat.get(k) is not None for k in ("p50_ms", "p95_ms", "p99_ms")):
            rows.append((r["tool"], lat))

    if not rows:
        return f'<p class="muted">No {_esc(title.lower())} percentile data reported by participating tools.</p>'

    rows.sort(key=lambda item: float(item[1].get("p99_ms") or item[1].get("p50_ms") or 1e9))
    max_ms = max(
        (
            float(lat.get(k))
            for _, lat in rows
            for k in ("p50_ms", "p95_ms", "p99_ms")
            if lat.get(k) is not None
        ),
        default=1.0,
    )
    if max_ms <= 0:
        max_ms = 1.0

    row_h = 30
    gap = 8
    top_pad = 24
    left_pad = 96
    right_pad = 110
    width = 560
    chart_w = width - left_pad - right_pad
    height = top_pad + len(rows) * (row_h + gap) + 8

    parts = [
        f'<svg class="chart-svg" viewBox="0 0 {width} {max(height, 70)}" role="img" aria-label="{_esc(title)}">',
        f'<g class="svg-legend" transform="translate({left_pad}, 12)">'
        '<rect x="0" y="-8" width="10" height="8" rx="2" fill="#38bdf8"/><text x="14" y="0">p50</text>'
        '<rect x="52" y="-8" width="10" height="8" rx="2" fill="#fbbf24"/><text x="66" y="0">p95</text>'
        '<rect x="104" y="-8" width="10" height="8" rx="2" fill="#f43f5e"/><text x="118" y="0">p99 (ms, lower is better)</text>'
        "</g>",
    ]
    for i, (tool, lat) in enumerate(rows):
        y = top_pad + i * (row_h + gap)
        is_celer = tool == "celer"
        label_cls = "svg-label celer-label" if is_celer else "svg-label"
        parts.append(
            f'<text x="{left_pad - 10}" y="{y + 18}" text-anchor="end" class="{label_cls}">{_esc(tool)}</text>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y}" width="{chart_w}" height="{row_h}" rx="4" fill="#0f172a"/>'
        )
        for idx, (k, fill) in enumerate((("p50_ms", "#38bdf8"), ("p95_ms", "#fbbf24"), ("p99_ms", "#f43f5e"))):
            val = lat.get(k)
            if val is not None:
                bw = max(2.0, (float(val) / max_ms) * chart_w)
                parts.append(
                    f'<rect x="{left_pad}" y="{y + 3 + idx * 8}" width="{bw:.1f}" height="6" rx="2" fill="{fill}"/>'
                )
        p99 = lat.get("p99_ms")
        p50 = lat.get("p50_ms")
        lbl = f"p99 {_fmt_ms(p99)}ms" if p99 is not None else f"p50 {_fmt_ms(p50)}ms"
        parts.append(
            f'<text x="{left_pad + chart_w + 8}" y="{y + 18}" class="svg-val">{_esc(lbl)}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def _render_matrix(run: dict[str, Any]) -> str:
    tools_seen: list[str] = []
    for sc in run.get("scenarios", []):
        for r in sc.get("results", []):
            if r["tool"] not in tools_seen:
                tools_seen.append(r["tool"])
    # Put celer first, then alphabetical
    tools_ordered = sorted(tools_seen, key=lambda t: (0 if t == "celer" else 1, t))

    header_cells = "".join(
        f'<th class="num{" celer-col" if t == "celer" else ""}">{_esc(t)}</th>' for t in tools_ordered
    )
    body_rows: list[str] = []
    for sc in run.get("scenarios", []):
        sc_id = sc["scenario_id"]
        cat = sc["category"]
        rank_map = _rank_results_by_rps(sc.get("results", []))
        total_ranked = len(rank_map)
        by_tool = {r["tool"]: r for r in sc.get("results", [])}
        any_srv_bound = any(r.get("server_bound") for r in sc.get("results", []))
        sb_badge = ' <span class="badge warn">SERVER-BOUND</span>' if any_srv_bound else ""

        cells = [
            f'<td><a class="sc-link" href="#sc-{_esc(sc_id)}">{_esc(sc["name"])}</a>'
            f'<div class="sc-sub"><span class="cat-pill">{_esc(cat)}</span>{sb_badge}</div></td>'
        ]
        for tool in tools_ordered:
            r = by_tool.get(tool)
            td_cls = "num celer-col" if tool == "celer" else "num"
            if r is None:
                cells.append(f'<td class="{td_cls} muted-cell">—</td>')
                continue
            if r.get("status") != "ok" or r.get("rps") is None:
                cells.append(
                    f'<td class="{td_cls}"><span class="badge fail">{_esc(str(r.get("status", "err")).upper())}</span></td>'
                )
                continue
            rank = rank_map.get(tool)
            rank_cls = "rank-other"
            if rank == 1:
                rank_cls = "rank-1"
            elif rank == 2:
                rank_cls = "rank-2"
            elif rank == 3:
                rank_cls = "rank-3"
            elif rank == total_ranked and total_ranked > 1:
                rank_cls = "rank-last"
            lat = r.get("latency_co") or r.get("latency_raw") or {}
            p99_str = f"p99 {_fmt_ms(lat.get('p99_ms'))}ms" if lat.get("p99_ms") is not None else "p99 —"
            cells.append(
                f'<td class="{td_cls}">'
                f'<div class="cell-rps">{_esc(_fmt_rps(r.get("rps")))}</div>'
                f'<div class="cell-sub"><span class="rank-pill {rank_cls}">#{rank}</span> {_esc(p99_str)}</div>'
                f"</td>"
            )
        body_rows.append(
            f'<tr data-category="{_esc(cat)}">{"".join(cells)}</tr>'
        )

    return (
        '<div class="table-wrap"><table class="matrix-table">'
        f"<thead><tr><th>Scenario</th>{header_cells}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody>"
        "</table></div>"
    )


def _render_scenario_cards(run: dict[str, Any]) -> str:
    cards: list[str] = []
    for sc in run.get("scenarios", []):
        sc_id = sc["scenario_id"]
        cat = sc["category"]
        results = sc.get("results", [])
        rank_map = _rank_results_by_rps(results)
        total_ranked = len(rank_map)
        any_srv_bound = any(r.get("server_bound") for r in results)

        sorted_results = sorted(
            results,
            key=lambda r: (
                rank_map.get(r["tool"], 999),
                r["tool"],
            ),
        )

        has_co = any(r.get("latency_co") is not None for r in results)
        has_raw = any(r.get("latency_raw") is not None for r in results)

        lat_blocks: list[str] = []
        if has_co:
            lat_blocks.append(
                '<div class="chart-box"><h4>CO-Corrected Latency (ms)</h4>'
                + _render_latency_svg(results, "latency_co", "CO-Corrected Latency")
                + "</div>"
            )
        if has_raw:
            lat_blocks.append(
                '<div class="chart-box"><h4>Raw Latency (ms)</h4>'
                + _render_latency_svg(results, "latency_raw", "Raw Latency")
                + "</div>"
            )

        table_rows: list[str] = []
        cmd_items: list[str] = []
        for r in sorted_results:
            tool = r["tool"]
            rank = rank_map.get(tool)
            rank_txt = f"#{rank}/{total_ranked}" if rank is not None else str(r.get("status", "ERR")).upper()
            lat = r.get("latency_raw") or {}
            lat_co = r.get("latency_co") or {}
            # Display primary latency (CO if raw missing, else raw; CO p99 shown in dedicated col when present)
            disp_lat = lat if lat else lat_co
            row_cls = "celer-row" if tool == "celer" else ""
            co_cell = (
                f'<td class="num">{_esc(_fmt_ms(lat_co.get("p99_ms")))}</td>' if has_co else ""
            )
            srv_cpu = f'{r["server_cpu_pct"]:.0f}%' if r.get("server_cpu_pct") is not None else "—"
            table_rows.append(
                f'<tr class="{row_cls}">'
                f"<td><strong>{_esc(rank_txt)}</strong></td>"
                f'<td><span class="dot" style="background:{TOOL_COLORS.get(tool, "#94a3b8")}"></span>{_esc(tool)}</td>'
                f'<td class="num">{_esc(_fmt_rps(r.get("rps")))}</td>'
                f'<td class="num">{_esc(_fmt_ms(disp_lat.get("mean_ms")))}</td>'
                f'<td class="num">{_esc(_fmt_ms(disp_lat.get("p50_ms")))}</td>'
                f'<td class="num">{_esc(_fmt_ms(disp_lat.get("p95_ms")))}</td>'
                f'<td class="num">{_esc(_fmt_ms(disp_lat.get("p99_ms")))}</td>'
                f"{co_cell}"
                f'<td class="num">{_esc(_fmt_ms(disp_lat.get("max_ms")))}</td>'
                f'<td class="num">{_esc(_fmt_ms(r.get("rx_mb_per_sec")))}</td>'
                f'<td class="num">{_esc(_fmt_num(int(r.get("succeeded_2xx", 0))))}</td>'
                f'<td class="num">{_esc(_fmt_num(int(r.get("non_2xx_responses", 0))))}</td>'
                f'<td class="num">{_esc(_fmt_num(int(r.get("transport_errors", 0))))}</td>'
                f'<td class="num">{_esc(srv_cpu)}</td>'
                "</tr>"
            )
            cmd_str = " ".join(r.get("command", []))
            err_note = f"  [error: {r['error_excerpt']}]" if r.get("error_excerpt") else ""
            cmd_items.append(f"<li><code>{_esc(tool)}: {_esc(cmd_str)}{_esc(err_note)}</code></li>")

        co_th = '<th class="num">CO p99 (ms)</th>' if has_co else ""
        rate_meta = f' · Target {sc["rate_rps"]:,} RPS' if sc.get("rate_rps") else ""
        sb_pill = ' <span class="badge warn">SERVER-BOUND (&gt;90% Core 0 CPU)</span>' if any_srv_bound else ""

        cards.append(
            f'<section class="card scenario-card" id="sc-{_esc(sc_id)}" data-category="{_esc(cat)}">'
            f'<div class="sc-header"><div>'
            f'<h3>{_esc(sc["name"])} <span class="cat-pill">{_esc(cat)}</span>{sb_pill}</h3>'
            f'<p class="muted">{_esc(sc["description"])} '
            f'({sc["protocol"].upper()} · c={sc["concurrency"]} · {sc["duration_secs"]}s{rate_meta} · '
            f'order: {_esc(", ".join(sc.get("tool_order", [])))})</p>'
            f"</div></div>"
            f'<div class="charts-grid">'
            f'<div class="chart-box"><h4>Throughput (Requests / sec — higher is better)</h4>'
            f"{_render_rps_svg(results)}</div>"
            f"{''.join(lat_blocks)}"
            f"</div>"
            f'<div class="table-wrap"><table class="data-table">'
            f"<thead><tr><th>Rank</th><th>Tool</th><th class=\"num\">RPS</th>"
            f"<th class=\"num\">Mean (ms)</th><th class=\"num\">p50 (ms)</th>"
            f"<th class=\"num\">p95 (ms)</th><th class=\"num\">p99 (ms)</th>{co_th}"
            f"<th class=\"num\">Max (ms)</th><th class=\"num\">RX MiB/s</th>"
            f"<th class=\"num\">2xx</th><th class=\"num\">Non-2xx</th>"
            f"<th class=\"num\">Errors</th><th class=\"num\">Srv CPU</th></tr></thead>"
            f"<tbody>{''.join(table_rows)}</tbody></table></div>"
            f'<details class="cmd-details"><summary>Exact Commands &amp; Diagnostics</summary>'
            f'<ul class="cmd-list">{"".join(cmd_items)}</ul></details>'
            f"</section>"
        )
    return "\n".join(cards)


def _compact_history_for_embed(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip verbose command arrays and error dumps from embedded historic runs to keep HTML compact."""
    compact: list[dict[str, Any]] = []
    for run in runs[-MAX_EMBEDDED_HISTORY:]:
        c_scenarios = []
        for sc in run.get("scenarios", []):
            c_results = []
            for r in sc.get("results", []):
                lat = r.get("latency_co") or r.get("latency_raw") or {}
                c_results.append(
                    {
                        "tool": r["tool"],
                        "status": r.get("status"),
                        "rps": r.get("rps"),
                        "p50_ms": lat.get("p50_ms"),
                        "p95_ms": lat.get("p95_ms"),
                        "p99_ms": lat.get("p99_ms"),
                    }
                )
            c_scenarios.append(
                {
                    "scenario_id": sc["scenario_id"],
                    "name": sc["name"],
                    "category": sc["category"],
                    "fingerprint": sc.get("fingerprint", ""),
                    "results": c_results,
                }
            )
        summary = _compute_celer_summary(run)
        compact.append(
            {
                "run_id": run["run_id"],
                "timestamp_utc": run["timestamp_utc"],
                "status": run.get("status", "complete"),
                "suite_duration_secs": run.get("suite_duration_secs"),
                "git_commit": run.get("host", {}).get("git_commit"),
                "celer_avg_rank": summary["avg_rank"],
                "celer_wins": summary["wins"],
                "celer_last": summary["last_count"],
                "scenarios": c_scenarios,
            }
        )
    return compact


def render_html_report(latest_run: dict[str, Any], history_runs: list[dict[str, Any]]) -> str:
    """Render a complete, self-contained offline HTML5 benchmark report."""
    summary = _compute_celer_summary(latest_run)
    host = latest_run.get("host", {})
    versions = latest_run.get("tool_versions", {})
    categories: list[str] = []
    for sc in latest_run.get("scenarios", []):
        if sc["category"] not in categories:
            categories.append(sc["category"])

    cat_buttons = ['<button type="button" class="filter-btn active" data-cat="ALL">All</button>']
    for cat in categories:
        cat_buttons.append(
            f'<button type="button" class="filter-btn" data-cat="{_esc(cat)}">{_esc(cat)}</button>'
        )

    avg_rank_str = f"#{summary['avg_rank']:.2f}" if summary["avg_rank"] is not None else "—"
    status_badge_cls = "pass" if latest_run.get("status") == "complete" else "warn"
    git_label = host.get("git_commit") or "n/a"
    if host.get("git_dirty"):
        git_label += " (dirty)"

    version_rows = "".join(
        f"<tr><td><code>{_esc(t)}</code></td><td><code>{_esc(v)}</code></td></tr>"
        for t, v in sorted(versions.items())
    )

    embedded_history = _compact_history_for_embed(history_runs)
    history_json = _safe_json_for_script(embedded_history)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Celer Comparative Benchmark Report — {_esc(latest_run['run_id'])}</title>
<style>
:root {{
  --bg: #0b1120;
  --surface: #111827;
  --card: #1e293b;
  --border: #334155;
  --fg: #f8fafc;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --pass: #22c55e;
  --warn: #f59e0b;
  --fail: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; padding: 0; background: var(--bg); color: var(--fg);
  font-family: var(--sans); line-height: 1.5; -webkit-font-smoothing: antialiased;
}}
.container {{ max-width: 1320px; margin: 0 auto; padding: 28px 20px 64px; }}
header.hero {{
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end;
  gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 24px;
}}
header.hero h1 {{ margin: 0; font-size: 1.85rem; letter-spacing: -0.02em; }}
.hero-sub {{ color: var(--muted); margin: 4px 0 0; font-size: 0.92rem; }}
.hero-meta {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
.badge {{
  display: inline-block; padding: 2px 9px; border-radius: 999px;
  font-size: 0.74rem; font-weight: 600; letter-spacing: 0.03em; text-transform: uppercase;
}}
.badge.pass {{ background: rgba(34,197,94,0.15); color: #4ade80; border: 1px solid rgba(34,197,94,0.35); }}
.badge.warn {{ background: rgba(245,158,11,0.15); color: #fbbf24; border: 1px solid rgba(245,158,11,0.35); }}
.badge.fail {{ background: rgba(239,68,68,0.15); color: #f87171; border: 1px solid rgba(239,68,68,0.35); }}
.badge.info {{ background: rgba(56,189,248,0.12); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.3); }}
.kpi-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
  gap: 14px; margin-bottom: 28px;
}}
.kpi {{
  background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
}}
.kpi-label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }}
.kpi-val {{ font-size: 1.65rem; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }}
.kpi-sub {{ color: var(--muted); font-size: 0.8rem; margin-top: 2px; }}
.card {{
  background: var(--card); border: 1px solid var(--border); border-radius: 14px;
  padding: 20px; margin-bottom: 22px;
}}
h2 {{ margin: 0 0 12px; font-size: 1.25rem; letter-spacing: -0.01em; }}
h3 {{ margin: 0 0 6px; font-size: 1.1rem; }}
h4 {{ margin: 0 0 8px; font-size: 0.88rem; color: var(--muted); font-weight: 600; text-transform: uppercase; letter-spacing: 0.03em; }}
.muted {{ color: var(--muted); font-size: 0.88rem; margin: 0; }}
.filter-bar {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }}
.filter-btn {{
  background: var(--surface); color: var(--muted); border: 1px solid var(--border);
  border-radius: 8px; padding: 6px 12px; font-size: 0.84rem; cursor: pointer; font-weight: 500;
}}
.filter-btn.active, .filter-btn:hover {{
  background: rgba(56,189,248,0.15); color: var(--accent); border-color: var(--accent);
}}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; }}
th, td {{ padding: 9px 10px; border-bottom: 1px solid var(--border); text-align: left; white-space: nowrap; }}
th {{ color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; background: var(--surface); }}
.num {{ text-align: right; font-variant-numeric: tabular-nums; font-family: var(--mono); }}
.celer-col {{ background: rgba(56,189,248,0.06); }}
.celer-row {{ background: rgba(56,189,248,0.09); }}
.muted-cell {{ color: #475569; }}
.sc-link {{ color: var(--fg); text-decoration: none; font-weight: 600; }}
.sc-link:hover {{ color: var(--accent); text-decoration: underline; }}
.sc-sub {{ margin-top: 3px; }}
.cat-pill {{
  display: inline-block; padding: 1px 7px; border-radius: 6px; font-size: 0.72rem;
  background: #0f172a; color: var(--muted); border: 1px solid var(--border); vertical-align: middle;
}}
.cell-rps {{ font-weight: 600; color: var(--fg); }}
.cell-sub {{ font-size: 0.74rem; color: var(--muted); margin-top: 2px; }}
.rank-pill {{
  display: inline-block; padding: 0 5px; border-radius: 4px; font-size: 0.7rem; font-weight: 700;
}}
.rank-1 {{ background: rgba(34,197,94,0.2); color: #4ade80; }}
.rank-2 {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
.rank-3 {{ background: rgba(251,191,36,0.2); color: #fcd34d; }}
.rank-other {{ background: rgba(148,163,184,0.15); color: #cbd5e1; }}
.rank-last {{ background: rgba(239,68,68,0.18); color: #fca5a5; }}
.charts-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
  gap: 16px; margin: 16px 0;
}}
.chart-box {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px;
}}
.chart-svg {{ width: 100%; height: auto; display: block; }}
.svg-label {{ fill: #cbd5e1; font-size: 12px; font-family: var(--mono); }}
.svg-label.celer-label {{ fill: #38bdf8; font-weight: 700; }}
.svg-val {{ fill: #e2e8f0; font-size: 11.5px; font-family: var(--mono); }}
.svg-err {{ fill: #f87171; font-size: 11px; font-family: var(--mono); font-weight: 600; }}
.svg-legend text {{ fill: #94a3b8; font-size: 11px; font-family: var(--sans); }}
.dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 7px; vertical-align: middle; }}
.cmd-details {{ margin-top: 12px; }}
.cmd-details summary {{ cursor: pointer; color: var(--muted); font-size: 0.82rem; user-select: none; }}
.cmd-list {{ margin: 8px 0 0; padding-left: 18px; }}
.cmd-list li {{ margin: 4px 0; font-size: 0.78rem; color: #cbd5e1; word-break: break-all; }}
.cmd-list code {{ font-family: var(--mono); }}
.history-controls {{ display: flex; flex-wrap: wrap; gap: 12px; align-items: center; margin-bottom: 14px; }}
.history-controls label {{ font-size: 0.84rem; color: var(--muted); display: flex; align-items: center; gap: 6px; }}
select {{
  background: var(--surface); color: var(--fg); border: 1px solid var(--border);
  border-radius: 8px; padding: 6px 10px; font-family: var(--mono); font-size: 0.82rem;
}}
.delta-pos {{ color: #4ade80; font-weight: 600; }}
.delta-neg {{ color: #f87171; font-weight: 600; }}
.hidden {{ display: none !important; }}
.meta-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px;
}}
.kv-list {{ list-style: none; padding: 0; margin: 0; font-size: 0.86rem; }}
.kv-list li {{ display: flex; justify-content: space-between; gap: 12px; padding: 6px 0; border-bottom: 1px solid var(--border); }}
.kv-list span:first-child {{ color: var(--muted); }}
.kv-list code {{ font-family: var(--mono); color: var(--fg); }}
</style>
</head>
<body>
<div class="container">
  <header class="hero">
    <div>
      <h1>Celer Comparative HTTP Benchmark Report</h1>
      <p class="hero-sub">Run <code>{_esc(latest_run['run_id'])}</code> · {_esc(latest_run['timestamp_utc'])} · Honest, duration-bound, multi-scenario comparison</p>
    </div>
    <div class="hero-meta">
      <span class="badge {status_badge_cls}">{_esc(latest_run.get('status', 'complete'))}</span>
      <span class="badge info">git {_esc(git_label)}</span>
      <span class="badge info">{_esc(len(history_runs))} historic run(s)</span>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Scenarios</div>
      <div class="kpi-val">{len(latest_run.get('scenarios', []))}</div>
      <div class="kpi-sub">All duration-bound, &ge;2 tools</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Suite Wall Time</div>
      <div class="kpi-val">{latest_run.get('suite_duration_secs', 0.0):.1f}s</div>
      <div class="kpi-sub">Budget ceiling: 600s (10 min)</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Celer Avg Rank</div>
      <div class="kpi-val" style="color:var(--accent)">{_esc(avg_rank_str)}</div>
      <div class="kpi-sub">Across {summary['ranked_scenarios']} ranked scenarios</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Celer #1 Wins</div>
      <div class="kpi-val" style="color:var(--pass)">{summary['wins']}</div>
      <div class="kpi-sub">Top-3 podiums: {summary['podiums']}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Celer Last Place</div>
      <div class="kpi-val" style="color:{'var(--fail)' if summary['last_count'] else 'var(--fg)'}">{summary['last_count']}</div>
      <div class="kpi-sub">Errors / unranked: {summary['errors']}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Host Topology</div>
      <div class="kpi-val">{_esc(host.get('cpu_cores', '?'))} vCPU</div>
      <div class="kpi-sub">Srv Core {_esc(host.get('server_cores', '?'))} · Cli Core {_esc(host.get('client_cores', '?'))}</div>
    </div>
  </section>

  <section class="card">
    <h2>Scenario &times; Tool Matrix (RPS &amp; p99 Latency)</h2>
    <div class="filter-bar" id="category-filters">{"".join(cat_buttons)}</div>
    {_render_matrix(latest_run)}
  </section>

  <div id="scenarios-container">
    {_render_scenario_cards(latest_run)}
  </div>

  <section class="card" id="history-section">
    <h2>Historic Runs &amp; Trend Explorer</h2>
    <p class="muted" style="margin-bottom:12px;">Every benchmark run is saved atomically to <code>benchmarks/history/run-*.json</code>. Compare any two historic runs or inspect Celer's RPS trend across runs.</p>
    <div class="history-controls" id="history-controls"></div>
    <div id="history-trend-box" class="chart-box" style="margin-bottom:14px;"></div>
    <div class="table-wrap" id="history-diff-box"></div>
    <div class="table-wrap" id="history-list-box" style="margin-top:14px;"></div>
  </section>

  <section class="card">
    <h2>Methodology, Fairness &amp; Environment</h2>
    <div class="meta-grid">
      <div>
        <h4>Host &amp; Kernel</h4>
        <ul class="kv-list">
          <li><span>CPU</span><code>{_esc(host.get('cpu_model', 'unknown'))}</code></li>
          <li><span>Cores / RAM</span><code>{_esc(host.get('cpu_cores', '?'))} cores / {_esc(host.get('ram_gb', '?'))} GiB</code></li>
          <li><span>Core Pinning</span><code>server={_esc(host.get('server_cores', '?'))}, client={_esc(host.get('client_cores', '?'))} (t={_esc(host.get('client_threads', '?'))})</code></li>
          <li><span>Kernel</span><code>{_esc(host.get('kernel', 'unknown'))}</code></li>
          <li><span>Ephemeral Ports</span><code>{_esc(host.get('ip_local_port_range', 'unknown'))}</code></li>
          <li><span>tcp_max_tw_buckets</span><code>{_esc(host.get('tcp_max_tw_buckets', 'unknown'))}</code></li>
        </ul>
      </div>
      <div>
        <h4>Fairness &amp; Exclusions</h4>
        <ul class="kv-list">
          <li><span>Target Server</span><code>celer server (release, Hyper zero-alloc)</code></li>
          <li><span>Coordinated Omission</span><code>Raw &amp; CO-corrected kept strictly separate</code></li>
          <li><span>TLS Verification</span><code>Ephemeral local CA (--cacert / SSL_CERT_FILE), zero --insecure</code></li>
          <li><span>HTTP/3 (QUIC)</span><code>Wired &amp; verified in celer; nixpkgs oha/h2load lack H3 builds</code></li>
          <li><span>k6 Redirects</span><code>Parsed iterations for 1-chain parity</code></li>
          <li><span>No-KeepAlive</span><code>Runs last with fresh server port per tool</code></li>
        </ul>
      </div>
    </div>
    <h4 style="margin-top:18px;">Tool Versions</h4>
    <div class="table-wrap">
      <table><thead><tr><th>Tool</th><th>Version</th></tr></thead><tbody>{version_rows}</tbody></table>
    </div>
  </section>
</div>

<script type="application/json" id="bench-history">{history_json}</script>
<script>
(function() {{
  "use strict";
  const filterBtns = document.querySelectorAll("#category-filters .filter-btn");
  filterBtns.forEach((btn) => {{
    btn.addEventListener("click", () => {{
      const cat = btn.getAttribute("data-cat");
      filterBtns.forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".matrix-table tbody tr, .scenario-card").forEach((el) => {{
        const match = cat === "ALL" || el.getAttribute("data-category") === cat;
        el.classList.toggle("hidden", !match);
      }});
    }});
  }});

  const raw = document.getElementById("bench-history").textContent;
  const runs = JSON.parse(raw);

  function el(tag, attrs, text) {{
    const node = document.createElement(tag);
    if (attrs) {{
      Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v));
    }}
    if (text !== undefined && text !== null) {{
      node.textContent = String(text);
    }}
    return node;
  }}

  function svgEl(tag, attrs, text) {{
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {{
      Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
    }}
    if (text !== undefined && text !== null) {{
      node.textContent = String(text);
    }}
    return node;
  }}

  // Historic runs summary table
  const listBox = document.getElementById("history-list-box");
  const listTbl = el("table");
  const thead = el("thead");
  const htr = el("tr");
  ["Run ID", "Timestamp (UTC)", "Status", "Git", "Duration", "Celer Avg Rank", "Wins", "Last"].forEach((h) => {{
    htr.appendChild(el("th", null, h));
  }});
  thead.appendChild(htr);
  listTbl.appendChild(thead);
  const tbody = el("tbody");
  runs.slice().reverse().forEach((r) => {{
    const tr = el("tr");
    tr.appendChild(el("td", null, r.run_id));
    tr.appendChild(el("td", null, r.timestamp_utc));
    tr.appendChild(el("td", null, r.status));
    tr.appendChild(el("td", null, r.git_commit || "n/a"));
    tr.appendChild(el("td", {{ class: "num" }}, r.suite_duration_secs != null ? r.suite_duration_secs.toFixed(1) + "s" : "—"));
    tr.appendChild(el("td", {{ class: "num" }}, r.celer_avg_rank != null ? "#" + r.celer_avg_rank.toFixed(2) : "—"));
    tr.appendChild(el("td", {{ class: "num" }}, r.celer_wins));
    tr.appendChild(el("td", {{ class: "num" }}, r.celer_last));
    tbody.appendChild(tr);
  }});
  listTbl.appendChild(tbody);
  listBox.appendChild(listTbl);

  const controls = document.getElementById("history-controls");
  const trendBox = document.getElementById("history-trend-box");
  const diffBox = document.getElementById("history-diff-box");

  if (!runs.length) {{
    trendBox.appendChild(el("p", {{ class: "muted" }}, "No historic runs recorded yet."));
    return;
  }}

  // Scenario selector for trend chart
  const latestScenarios = runs[runs.length - 1].scenarios || [];
  const scSelect = el("select", {{ id: "trend-scenario" }});
  latestScenarios.forEach((sc) => {{
    scSelect.appendChild(el("option", {{ value: sc.scenario_id }}, sc.name));
  }});
  const scLbl = el("label", null, "Trend Scenario: ");
  scLbl.appendChild(scSelect);
  controls.appendChild(scLbl);

  function renderTrend(scId) {{
    trendBox.textContent = "";
    const points = [];
    runs.forEach((r) => {{
      const sc = (r.scenarios || []).find((s) => s.scenario_id === scId);
      if (!sc) return;
      const celer = (sc.results || []).find((x) => x.tool === "celer");
      const okRps = (sc.results || []).filter((x) => x.status === "ok" && x.rps != null).map((x) => x.rps);
      const best = okRps.length ? Math.max(...okRps) : null;
      points.push({{
        run_id: r.run_id,
        celer_rps: celer && celer.status === "ok" ? celer.rps : null,
        best_rps: best,
      }});
    }});
    if (points.length < 2) {{
      trendBox.appendChild(
        el("p", {{ class: "muted" }}, "Run the benchmark suite a second time to plot historic RPS trends across runs.")
      );
      return;
    }}
    const W = 720, H = 180, padL = 70, padR = 24, padT = 20, padB = 34;
    const maxVal = Math.max(...points.map((p) => Math.max(p.celer_rps || 0, p.best_rps || 0)), 1);
    const svg = svgEl("svg", {{ class: "chart-svg", viewBox: "0 0 " + W + " " + H }});
    svg.appendChild(svgEl("rect", {{ x: padL, y: padT, width: W - padL - padR, height: H - padT - padB, fill: "#0f172a", rx: 6 }}));
    function xAt(i) {{ return padL + (i / (points.length - 1)) * (W - padL - padR); }}
    function yAt(v) {{ return H - padB - (v / maxVal) * (H - padT - padB); }}
    const bestPts = points.filter((p) => p.best_rps != null).map((p, i) => xAt(i).toFixed(1) + "," + yAt(p.best_rps).toFixed(1)).join(" ");
    const celerPts = points.filter((p) => p.celer_rps != null).map((p, i) => xAt(i).toFixed(1) + "," + yAt(p.celer_rps).toFixed(1)).join(" ");
    if (bestPts) svg.appendChild(svgEl("polyline", {{ fill: "none", stroke: "#94a3b8", "stroke-width": 2, "stroke-dasharray": "4,4", points: bestPts }}));
    if (celerPts) svg.appendChild(svgEl("polyline", {{ fill: "none", stroke: "#38bdf8", "stroke-width": 2.5, points: celerPts }}));
    points.forEach((p, i) => {{
      if (p.celer_rps != null) {{
        svg.appendChild(svgEl("circle", {{ cx: xAt(i).toFixed(1), cy: yAt(p.celer_rps).toFixed(1), r: 3.5, fill: "#38bdf8" }}));
      }}
    }});
    svg.appendChild(svgEl("text", {{ x: padL - 8, y: padT + 8, "text-anchor": "end", class: "svg-val" }}, Math.round(maxVal).toLocaleString()));
    svg.appendChild(svgEl("text", {{ x: padL - 8, y: H - padB, "text-anchor": "end", class: "svg-val" }}, "0"));
    svg.appendChild(svgEl("text", {{ x: padL, y: H - 10, class: "svg-val" }}, points[0].run_id));
    svg.appendChild(svgEl("text", {{ x: W - padR, y: H - 10, "text-anchor": "end", class: "svg-val" }}, points[points.length - 1].run_id));
    trendBox.appendChild(svg);
  }}
  scSelect.addEventListener("change", () => renderTrend(scSelect.value));
  if (latestScenarios.length) renderTrend(latestScenarios[0].scenario_id);

  // Run-to-run diff selector (when >= 2 runs exist)
  if (runs.length >= 2) {{
    const baseSel = el("select");
    const candSel = el("select");
    runs.forEach((r, idx) => {{
      baseSel.appendChild(el("option", {{ value: String(idx) }}, r.run_id));
      candSel.appendChild(el("option", {{ value: String(idx) }}, r.run_id));
    }});
    baseSel.value = String(runs.length - 2);
    candSel.value = String(runs.length - 1);
    const bLbl = el("label", null, "Baseline: "); bLbl.appendChild(baseSel);
    const cLbl = el("label", null, "Candidate: "); cLbl.appendChild(candSel);
    controls.appendChild(bLbl);
    controls.appendChild(cLbl);

    function renderDiff() {{
      diffBox.textContent = "";
      const base = runs[Number(baseSel.value)];
      const cand = runs[Number(candSel.value)];
      const baseMap = new Map((base.scenarios || []).map((s) => [s.scenario_id, s]));
      const candMap = new Map((cand.scenarios || []).map((s) => [s.scenario_id, s]));
      const allIds = Array.from(new Set([...baseMap.keys(), ...candMap.keys()]));
      const tbl = el("table");
      const th = el("thead");
      const tr = el("tr");
      ["Scenario", "Config", "Celer Base RPS", "Celer Cand RPS", "Delta %"].forEach((h) => tr.appendChild(el("th", null, h)));
      th.appendChild(tr); tbl.appendChild(th);
      const tb = el("tbody");
      allIds.forEach((id) => {{
        const bs = baseMap.get(id);
        const cs = candMap.get(id);
        const row = el("tr");
        row.appendChild(el("td", null, (cs || bs).name));
        let cfgNote = "same";
        if (!bs) cfgNote = "added";
        else if (!cs) cfgNote = "removed";
        else if (bs.fingerprint !== cs.fingerprint) cfgNote = "config changed";
        row.appendChild(el("td", null, cfgNote));
        const br = bs ? (bs.results || []).find((x) => x.tool === "celer") : null;
        const cr = cs ? (cs.results || []).find((x) => x.tool === "celer") : null;
        const bv = br && br.status === "ok" ? br.rps : null;
        const cv = cr && cr.status === "ok" ? cr.rps : null;
        row.appendChild(el("td", {{ class: "num" }}, bv != null ? bv.toFixed(1) : "—"));
        row.appendChild(el("td", {{ class: "num" }}, cv != null ? cv.toFixed(1) : "—"));
        const dCell = el("td", {{ class: "num" }});
        if (bv != null && cv != null && bv > 0) {{
          const pct = ((cv - bv) / bv) * 100;
          dCell.textContent = (pct >= 0 ? "+" : "") + pct.toFixed(1) + "%";
          dCell.classList.add(pct >= 0 ? "delta-pos" : "delta-neg");
        }} else {{
          dCell.textContent = "—";
        }}
        row.appendChild(dCell);
        tb.appendChild(row);
      }});
      tbl.appendChild(tb);
      diffBox.appendChild(tbl);
    }}
    baseSel.addEventListener("change", renderDiff);
    candSel.addEventListener("change", renderDiff);
    renderDiff();
  }}
}})();
</script>
</body>
</html>
"""


def write_html_report(output_path: Path, latest_run: dict[str, Any], history_runs: list[dict[str, Any]]) -> Path:
    """Atomically write the self-contained offline HTML5 report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html_text = render_html_report(latest_run, history_runs)
    fd, tmp_name = tempfile.mkstemp(prefix=".report-", suffix=".html.tmp", dir=str(output_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(html_text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return output_path
