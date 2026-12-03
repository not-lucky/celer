use crate::curl_export::format_curl_from_record;
use celer_core::{CelerError, Reporter, RunReport};
use std::io::Write;

/// Self-contained offline HTML5 report with zero external CDN dependencies.
#[derive(Debug, Clone, Copy)]
pub struct HtmlReporter {
    pub redact_secrets: bool,
}

impl Default for HtmlReporter {
    fn default() -> Self {
        Self {
            redact_secrets: true,
        }
    }
}

impl Reporter for HtmlReporter {
    fn format_name(&self) -> &'static str {
        "html"
    }

    fn write_report(&self, report: &RunReport, out: &mut dyn Write) -> Result<(), CelerError> {
        let primary = report
            .latency
            .co_corrected
            .as_ref()
            .unwrap_or(&report.latency.raw);
        let lat_label = if report.latency.co_corrected.is_some() {
            "CO-corrected"
        } else {
            "Raw Service"
        };
        let status_class = if report.verdict.passed {
            "pass"
        } else if report.metadata.interrupted {
            "warn"
        } else {
            "fail"
        };
        let status_text = if report.verdict.passed {
            "PASS"
        } else if report.metadata.interrupted {
            "INTERRUPTED"
        } else {
            "FAIL"
        };

        let rps_svg = render_rps_svg(report);
        let hist_svg = render_histogram_svg(primary);
        let phase_svg = render_phase_waterfall_svg(report);
        let status_rows = render_status_rows(report);
        let threshold_rows = render_threshold_rows(report);
        let sampled_rows = render_sampled_rows(report, self.redact_secrets);
        let bookmark_items = render_bookmark_items(report);

        let html = format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Celer Report — {method} {target}</title>
<style>
:root {{
  --bg: #0f172a; --card: #1e293b; --border: #334155; --fg: #f8fafc;
  --muted: #94a3b8; --accent: #38bdf8; --pass: #22c55e; --fail: #ef4444; --warn: #f59e0b;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
  background: var(--bg); color: var(--fg); line-height: 1.5; padding: 24px;
}}
.container {{ max-width: 1200px; margin: 0 auto; }}
header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; }}
h1 {{ font-size: 1.35rem; margin: 0; }}
.badge {{ padding: 4px 12px; border-radius: 999px; font-weight: 700; font-size: 0.85rem; }}
.badge.pass {{ background: rgba(34,197,94,0.2); color: var(--pass); border: 1px solid var(--pass); }}
.badge.fail {{ background: rgba(239,68,68,0.2); color: var(--fail); border: 1px solid var(--fail); }}
.badge.warn {{ background: rgba(245,158,11,0.2); color: var(--warn); border: 1px solid var(--warn); }}
.verdict {{ background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--accent); padding: 14px 18px; border-radius: 8px; margin-bottom: 20px; }}
.kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }}
.kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }}
.kpi .label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }}
.kpi .val {{ font-size: 1.4rem; font-weight: 700; margin-top: 4px; }}
.tabs {{ display: flex; gap: 8px; flex-wrap: wrap; border-bottom: 1px solid var(--border); margin-bottom: 18px; }}
.tab-btn {{
  background: transparent; color: var(--muted); border: none; border-bottom: 2px solid transparent;
  padding: 10px 14px; cursor: pointer; font-weight: 600; font-size: 0.9rem;
}}
.tab-btn.active {{ color: var(--accent); border-bottom-color: var(--accent); }}
.panel {{ display: none; background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 18px; }}
.panel.active {{ display: block; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.9rem; }}
th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
th {{ color: var(--muted); font-weight: 600; }}
td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem; }}
.copy-btn {{
  background: #334155; color: var(--fg); border: 1px solid #475569; border-radius: 5px;
  padding: 4px 10px; cursor: pointer; font-size: 0.8rem;
}}
.copy-btn:hover {{ background: #475569; }}
svg {{ width: 100%; height: auto; display: block; }}
.muted {{ color: var(--muted); font-size: 0.85rem; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>celer v{version} &middot; <code>{method} {target}</code></h1>
      <div class="muted">{protocol} &middot; {engine:?} &middot; {workers} workers &middot; {duration:.2}s</div>
    </div>
    <span class="badge {status_class}">{status_text}</span>
  </header>

  <div class="verdict">
    <strong>Verdict:</strong> {verdict_summary}
  </div>

  <div class="kpis">
    <div class="kpi"><div class="label">Mean RPS</div><div class="val">{rps_mean:.1}</div></div>
    <div class="kpi"><div class="label">Peak 1s RPS</div><div class="val">{rps_peak:.0}</div></div>
    <div class="kpi"><div class="label">p50 ({lat_label})</div><div class="val">{p50:.2} ms</div></div>
    <div class="kpi"><div class="label">p95 ({lat_label})</div><div class="val">{p95:.2} ms</div></div>
    <div class="kpi"><div class="label">p99 ({lat_label})</div><div class="val">{p99:.2} ms</div></div>
    <div class="kpi"><div class="label">Error Rate</div><div class="val">{err_pct:.2}%</div></div>
  </div>

  <div class="tabs">
    <button class="tab-btn active" onclick="showTab('overview', this)">Overview &amp; Percentiles</button>
    <button class="tab-btn" onclick="showTab('rps', this)">RPS Over Time</button>
    <button class="tab-btn" onclick="showTab('histogram', this)">Latency Histogram</button>
    <button class="tab-btn" onclick="showTab('phases', this)">Phase Waterfall</button>
    <button class="tab-btn" onclick="showTab('status', this)">Status &amp; Errors</button>
    <button class="tab-btn" onclick="showTab('inspector', this)">Sampled Requests</button>
  </div>

  <section id="tab-overview" class="panel active">
    <h3>Latency Percentiles ({lat_label})</h3>
    <table>
      <thead><tr><th>min</th><th class="num">mean</th><th class="num">p50</th><th class="num">p75</th><th class="num">p90</th><th class="num">p95</th><th class="num">p99</th><th class="num">p99.9</th><th class="num">max</th></tr></thead>
      <tbody>
        <tr>
          <td>{min:.3}ms</td><td class="num">{mean:.3}ms</td><td class="num">{p50:.3}ms</td>
          <td class="num">{p75:.3}ms</td><td class="num">{p90:.3}ms</td><td class="num">{p95:.3}ms</td>
          <td class="num">{p99:.3}ms</td><td class="num">{p999:.3}ms</td><td class="num">{max:.3}ms</td>
        </tr>
      </tbody>
    </table>
    {threshold_rows}
    {bookmark_items}
  </section>

  <section id="tab-rps" class="panel">
    <h3>RPS Over Time</h3>
    {rps_svg}
  </section>

  <section id="tab-histogram" class="panel">
    <h3>Latency Distribution ({lat_label})</h3>
    {hist_svg}
  </section>

  <section id="tab-phases" class="panel">
    <h3>Phase Timing Waterfall (Connection Reuse: {reuse_pct:.1}%)</h3>
    {phase_svg}
  </section>

  <section id="tab-status" class="panel">
    <h3>Status Codes &amp; Transport Errors</h3>
    {status_rows}
  </section>

  <section id="tab-inspector" class="panel">
    <h3>Sampled Slow / Failed Requests</h3>
    {sampled_rows}
  </section>
</div>
<script>
function showTab(name, btn) {{
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  btn.classList.add('active');
}}
function copyCurl(btn) {{
  const cmd = btn.getAttribute('data-curl');
  if (navigator.clipboard) {{
    navigator.clipboard.writeText(cmd).then(() => {{ btn.textContent = 'Copied!'; setTimeout(() => btn.textContent = 'Copy as cURL', 1500); }});
  }}
}}
</script>
</body>
</html>
"#,
            method = html_escape(&report.metadata.method),
            target = html_escape(&report.metadata.target),
            version = html_escape(&report.metadata.celer_version),
            protocol = html_escape(&report.metadata.protocol),
            engine = report.metadata.engine_used,
            workers = report.metadata.workers,
            duration = report.throughput.duration_secs,
            status_class = status_class,
            status_text = status_text,
            verdict_summary = html_escape(&report.verdict.summary),
            rps_mean = report.throughput.rps_mean,
            rps_peak = report.throughput.rps_peak_1s,
            lat_label = lat_label,
            min = primary.min_ms,
            mean = primary.mean_ms,
            p50 = primary.p50_ms,
            p75 = primary.p75_ms,
            p90 = primary.p90_ms,
            p95 = primary.p95_ms,
            p99 = primary.p99_ms,
            p999 = primary.p99_9_ms,
            max = primary.max_ms,
            err_pct = report.throughput.error_rate * 100.0,
            reuse_pct = report.phases.connection_reuse_ratio * 100.0,
            rps_svg = rps_svg,
            hist_svg = hist_svg,
            phase_svg = phase_svg,
            status_rows = status_rows,
            threshold_rows = threshold_rows,
            sampled_rows = sampled_rows,
            bookmark_items = bookmark_items,
        );

        out.write_all(html.as_bytes())?;
        Ok(())
    }
}

fn render_rps_svg(report: &RunReport) -> String {
    let series = &report.throughput.rps_series;
    if series.is_empty() {
        return "<p class=\"muted\">No per-second RPS samples recorded.</p>".to_string();
    }
    let w = 800.0f64;
    let h = 220.0f64;
    let pad = 36.0f64;
    let max_y = series.iter().copied().max().unwrap_or(1).max(1) as f64;
    let n = series.len().max(1);
    let mut points = String::new();
    for (i, &val) in series.iter().enumerate() {
        let x = pad
            + if n > 1 {
                (i as f64 / (n - 1) as f64) * (w - 2.0 * pad)
            } else {
                (w - 2.0 * pad) * 0.5
            };
        let y = (h - pad) - (val as f64 / max_y) * (h - 2.0 * pad);
        points.push_str(&format!("{x:.1},{y:.1} "));
    }

    let mut markers = String::new();
    let total_dur = report.throughput.duration_secs.max(1.0);
    for bm in &report.bookmarks {
        let frac = (bm.elapsed_secs / total_dur).clamp(0.0, 1.0);
        let x = pad + frac * (w - 2.0 * pad);
        markers.push_str(&format!(
            r##"<line x1="{x:.1}" y1="{pad:.1}" x2="{x:.1}" y2="{bottom:.1}" stroke="#f59e0b" stroke-dasharray="4 3" stroke-width="1.5"/>
<text x="{tx:.1}" y="{ty:.1}" fill="#f59e0b" font-size="11">{label}</text>"##,
            bottom = h - pad,
            tx = x + 4.0,
            ty = pad + 12.0,
            label = html_escape(&bm.label),
        ));
    }

    format!(
        r##"<svg viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg">
  <rect x="0" y="0" width="{w}" height="{h}" fill="#0f172a" rx="6"/>
  <polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{points}"/>
  {markers}
  <text x="{pad}" y="20" fill="#94a3b8" font-size="12">Peak: {max_y:.0} RPS</text>
  <text x="{pad}" y="{bottom_lbl}" fill="#94a3b8" font-size="11">0s .. {n}s</text>
</svg>"##,
        bottom_lbl = h - 10.0,
    )
}

fn render_histogram_svg(summary: &celer_core::LatencySummary) -> String {
    if summary.buckets.is_empty() {
        return "<p class=\"muted\">No histogram buckets available.</p>".to_string();
    }
    let w = 800.0f64;
    let row_h = 26.0f64;
    let h = (summary.buckets.len() as f64) * row_h + 24.0;
    let max_c = summary
        .buckets
        .iter()
        .map(|b| b.count)
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let mut bars = String::new();
    for (i, b) in summary.buckets.iter().enumerate() {
        let y = 12.0 + (i as f64) * row_h;
        let bar_w = (b.count as f64 / max_c) * 460.0;
        bars.push_str(&format!(
            r##"<text x="10" y="{ty:.1}" fill="#cbd5e1" font-size="12" font-family="monospace">{lo:>7.2}-{hi:>7.2}ms</text>
<rect x="190" y="{ry:.1}" width="{bar_w:.1}" height="18" fill="#38bdf8" rx="3"/>
<text x="{cx:.1}" y="{ty:.1}" fill="#94a3b8" font-size="12">{cnt}</text>"##,
            ty = y + 14.0,
            ry = y + 1.0,
            lo = b.lower_ms,
            hi = b.upper_ms,
            cx = 198.0 + bar_w,
            cnt = b.count,
        ));
    }
    format!(
        r##"<svg viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg">
  <rect x="0" y="0" width="{w}" height="{h}" fill="#0f172a" rx="6"/>
  {bars}
</svg>"##
    )
}

fn render_phase_waterfall_svg(report: &RunReport) -> String {
    let phases = [
        ("DNS", report.phases.dns.mean_ms, "#38bdf8"),
        ("TCP Connect", report.phases.tcp_connect.mean_ms, "#818cf8"),
        ("TLS", report.phases.tls_handshake.mean_ms, "#c084fc"),
        ("Req Write", report.phases.req_write.mean_ms, "#f472b6"),
        ("TTFB", report.phases.ttfb.mean_ms, "#f59e0b"),
        ("Body Read", report.phases.body_read.mean_ms, "#22c55e"),
    ];
    let total: f64 = phases.iter().map(|(_, v, _)| *v).sum::<f64>().max(1e-6);
    let mut rows = String::new();
    let mut offset = 0.0f64;
    for (i, (name, ms, color)) in phases.iter().enumerate() {
        let y = 14.0 + (i as f64) * 28.0;
        let x = 150.0 + (offset / total) * 520.0;
        let bar_w = ((*ms / total) * 520.0).max(2.0);
        offset += *ms;
        rows.push_str(&format!(
            r##"<text x="12" y="{ty:.1}" fill="#cbd5e1" font-size="12">{name}</text>
<rect x="{x:.1}" y="{ry:.1}" width="{bar_w:.1}" height="18" fill="{color}" rx="3"/>
<text x="685" y="{ty:.1}" fill="#94a3b8" font-size="12" font-family="monospace">{ms:.3} ms</text>"##,
            ty = y + 14.0,
            ry = y + 1.0,
        ));
    }
    format!(
        r##"<svg viewBox="0 0 800 196" xmlns="http://www.w3.org/2000/svg">
  <rect x="0" y="0" width="800" height="196" fill="#0f172a" rx="6"/>
  {rows}
</svg>"##
    )
}

fn render_status_rows(report: &RunReport) -> String {
    let mut out = String::from(
        "<table><thead><tr><th>Code / Error</th><th class=\"num\">Count</th></tr></thead><tbody>",
    );
    for (code, count) in &report.status_codes {
        out.push_str(&format!(
            "<tr><td>HTTP {code}</td><td class=\"num\">{count}</td></tr>"
        ));
    }
    for (kind, count) in &report.errors {
        out.push_str(&format!(
            "<tr><td>Error: {}</td><td class=\"num\">{count}</td></tr>",
            html_escape(&kind.to_string())
        ));
    }
    out.push_str("</tbody></table>");
    out
}

fn render_threshold_rows(report: &RunReport) -> String {
    if report.verdict.threshold_results.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "<h3>Threshold Gates</h3><table><thead><tr><th>Expression</th><th class=\"num\">Observed</th><th class=\"num\">Limit</th><th>Status</th></tr></thead><tbody>",
    );
    for tr in &report.verdict.threshold_results {
        let st = if tr.passed { "PASS" } else { "FAIL" };
        out.push_str(&format!(
            "<tr><td><code>{}</code></td><td class=\"num\">{:.4}</td><td class=\"num\">{:.4}</td><td><strong>{st}</strong></td></tr>",
            html_escape(&tr.expression),
            tr.observed,
            tr.threshold
        ));
    }
    out.push_str("</tbody></table>");
    out
}

fn render_bookmark_items(report: &RunReport) -> String {
    if report.bookmarks.is_empty() {
        return String::new();
    }
    let mut out = String::from("<h3>Bookmarks</h3><ul>");
    for bm in &report.bookmarks {
        out.push_str(&format!(
            "<li><strong>{:.2}s</strong> &mdash; {}</li>",
            bm.elapsed_secs,
            html_escape(&bm.label)
        ));
    }
    out.push_str("</ul>");
    out
}

fn render_sampled_rows(report: &RunReport, redact: bool) -> String {
    if report.sampled_requests.is_empty() {
        return "<p class=\"muted\">No slow or failed requests captured in this run.</p>"
            .to_string();
    }
    let mut out = String::from(
        "<table><thead><tr><th>ID</th><th>Status</th><th class=\"num\">Latency</th><th>Error</th><th>Reproduce</th></tr></thead><tbody>",
    );
    for rec in &report.sampled_requests {
        let status = rec
            .status_code
            .map_or_else(|| "-".to_string(), |c| c.to_string());
        let err = rec.error.map_or_else(|| "-".to_string(), |e| e.to_string());
        let curl = html_escape(&format_curl_from_record(rec, redact));
        out.push_str(&format!(
            "<tr><td>#{}</td><td>{status}</td><td class=\"num\">{:.3}ms</td><td>{}</td><td><button class=\"copy-btn\" data-curl=\"{curl}\" onclick=\"copyCurl(this)\">Copy as cURL</button></td></tr>",
            rec.request_id,
            rec.latency_ms,
            html_escape(&err),
        ));
    }
    out.push_str("</tbody></table>");
    out
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}
