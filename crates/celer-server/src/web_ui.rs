use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Json, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use celer_core::{
    CelerError, Guardrails, LiveControl, LiveSnapshot, MetricsSink, RequestSample, RunBookmark,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Embedded offline-first HTML/CSS/JS live dashboard (zero external CDN calls).
const WEB_UI_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Celer Live Web UI</title>
<style>
:root { --bg:#0f172a; --card:#1e293b; --border:#334155; --fg:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; }
* { box-sizing:border-box; }
body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); padding:20px; }
.wrap { max-width:1180px; margin:0 auto; }
header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:18px; }
h1 { margin:0; font-size:1.3rem; }
.pill { padding:4px 12px; border-radius:999px; font-size:0.82rem; font-weight:700; border:1px solid var(--ok); color:var(--ok); }
.pill.sat { border-color:var(--err); color:var(--err); }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:18px; }
.card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; }
.lbl { color:var(--muted); font-size:0.78rem; text-transform:uppercase; }
.val { font-size:1.4rem; font-weight:700; margin-top:4px; font-variant-numeric:tabular-nums; }
.row { display:grid; grid-template-columns:1fr 1fr; gap:14px; margin-bottom:16px; }
@media (max-width:860px) { .row { grid-template-columns:1fr; } }
button { background:#334155; color:var(--fg); border:1px solid #475569; border-radius:6px; padding:6px 12px; cursor:pointer; font-weight:600; }
button:hover { background:#475569; }
input[type=text], input[type=number] { background:#0f172a; color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:6px 10px; }
.controls { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:16px; }
.dropzone { border:2px dashed var(--border); border-radius:8px; padding:18px; text-align:center; color:var(--muted); }
.dropzone.over { border-color:var(--accent); color:var(--fg); }
table { width:100%; border-collapse:collapse; margin-top:10px; font-size:0.88rem; }
th,td { padding:7px 10px; border-bottom:1px solid var(--border); text-align:left; }
td.num,th.num { text-align:right; font-variant-numeric:tabular-nums; }
canvas { width:100%; height:180px; background:#0f172a; border-radius:6px; display:block; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Celer Live Web UI <span style="color:var(--muted);font-weight:400;font-size:0.9rem">(offline &middot; 4 Hz WebSocket)</span></h1>
    <span id="health" class="pill">Generator OK</span>
  </header>

  <div class="grid">
    <div class="card"><div class="lbl">Interval RPS</div><div id="rps" class="val">0</div></div>
    <div class="card"><div class="lbl">Total Requests</div><div id="total" class="val">0</div></div>
    <div class="card"><div class="lbl">p50 Latency</div><div id="p50" class="val">0.00 ms</div></div>
    <div class="card"><div class="lbl">p95 Latency</div><div id="p95" class="val">0.00 ms</div></div>
    <div class="card"><div class="lbl">p99 Latency</div><div id="p99" class="val">0.00 ms</div></div>
    <div class="card"><div class="lbl">Errors</div><div id="errs" class="val">0</div></div>
  </div>

  <div class="card controls">
    <strong>Live Controls:</strong>
    <button onclick="scaleLoad(0.9)">-10% Load</button>
    <button onclick="scaleLoad(1.1)">+10% Load</button>
    <input id="bmLabel" type="text" placeholder="Bookmark label (e.g. scaled pods)">
    <button onclick="addBookmark()">Drop Bookmark</button>
    <span id="ctrlStatus" style="color:var(--muted);font-size:0.85rem"></span>
  </div>

  <div class="row">
    <div class="card">
      <div class="lbl" style="margin-bottom:8px">RPS Over Time</div>
      <canvas id="rpsChart" width="520" height="180"></canvas>
    </div>
    <div class="card">
      <div class="lbl" style="margin-bottom:8px">p99 Latency (ms) Over Time</div>
      <canvas id="latChart" width="520" height="180"></canvas>
    </div>
  </div>

  <div class="card">
    <div class="lbl" style="margin-bottom:8px">Drag-and-Drop Side-by-Side JSON Report Comparison</div>
    <div id="dropzone" class="dropzone">Drop 2 saved Celer <code>schema_version: 1</code> JSON reports here to compare offline</div>
    <div id="cmpOut"></div>
  </div>
</div>
<script>
const rpsPts = [], latPts = [];
function drawSeries(canvasId, pts, color) {
  const c = document.getElementById(canvasId), ctx = c.getContext('2d');
  ctx.clearRect(0, 0, c.width, c.height);
  if (pts.length < 2) return;
  const max = Math.max(...pts, 1);
  ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.beginPath();
  pts.forEach((v, i) => {
    const x = (i / (pts.length - 1)) * (c.width - 20) + 10;
    const y = c.height - 15 - (v / max) * (c.height - 30);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.stroke();
}

const wsProto = location.protocol === 'https:' ? 'wss://' : 'ws://';
const ws = new WebSocket(wsProto + location.host + '/ws/metrics');
ws.onmessage = (ev) => {
  const s = JSON.parse(ev.data);
  document.getElementById('rps').textContent = s.interval_rps.toFixed(1);
  document.getElementById('total').textContent = s.total_requests;
  document.getElementById('p50').textContent = s.p50_ms.toFixed(2) + ' ms';
  document.getElementById('p95').textContent = s.p95_ms.toFixed(2) + ' ms';
  document.getElementById('p99').textContent = s.p99_ms.toFixed(2) + ' ms';
  document.getElementById('errs').textContent = s.error_count;
  const h = document.getElementById('health');
  if (s.generator_saturated) { h.textContent = 'SATURATED'; h.className = 'pill sat'; }
  else { h.textContent = 'Generator OK'; h.className = 'pill'; }
  rpsPts.push(s.interval_rps); if (rpsPts.length > 120) rpsPts.shift();
  latPts.push(s.p99_ms); if (latPts.length > 120) latPts.shift();
  drawSeries('rpsChart', rpsPts, '#38bdf8');
  drawSeries('latChart', latPts, '#f59e0b');
};

async function scaleLoad(factor) {
  const r = await fetch('/api/control', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ factor }) });
  const j = await r.json();
  document.getElementById('ctrlStatus').textContent = j.message || r.statusText;
}
async function addBookmark() {
  const label = document.getElementById('bmLabel').value || 'web-ui bookmark';
  const r = await fetch('/api/bookmark', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ label }) });
  const j = await r.json();
  document.getElementById('ctrlStatus').textContent = j.message || 'Bookmark saved';
  document.getElementById('bmLabel').value = '';
}

const loadedReports = [];
const dz = document.getElementById('dropzone');
dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('over'); });
dz.addEventListener('dragleave', () => dz.classList.remove('over'));
dz.addEventListener('drop', async e => {
  e.preventDefault(); dz.classList.remove('over');
  for (const f of e.dataTransfer.files) {
    try { loadedReports.push({ name: f.name, data: JSON.parse(await f.text()) }); } catch {}
  }
  while (loadedReports.length > 2) loadedReports.shift();
  if (loadedReports.length === 2) {
    const [a, b] = loadedReports;
    const rows = [
      ['Mean RPS', a.data.throughput.rps_mean, b.data.throughput.rps_mean],
      ['p50 (ms)', a.data.latency.raw.p50_ms, b.data.latency.raw.p50_ms],
      ['p95 (ms)', a.data.latency.raw.p95_ms, b.data.latency.raw.p95_ms],
      ['p99 (ms)', a.data.latency.raw.p99_ms, b.data.latency.raw.p99_ms],
      ['Error %', a.data.throughput.error_rate * 100, b.data.throughput.error_rate * 100],
    ];
    const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    let html = `<table><thead><tr><th>Metric</th><th class="num">${esc(a.name)}</th><th class="num">${esc(b.name)}</th><th class="num">Delta %</th></tr></thead><tbody>`;
    for (const [m, va, vb] of rows) {
      const pct = va ? (((vb - va) / va) * 100).toFixed(2) + '%' : 'n/a';
      html += `<tr><td>${m}</td><td class="num">${va.toFixed(3)}</td><td class="num">${vb.toFixed(3)}</td><td class="num">${pct}</td></tr>`;
    }
    html += '</tbody></table>';
    document.getElementById('cmpOut').innerHTML = html;
  }
});
</script>
</body>
</html>
"#;

/// Live Web UI state hub implementing `MetricsSink` and serving `/` + `/ws/metrics` + `/api/*`.
#[derive(Clone)]
pub struct WebUiHub {
    latest: Arc<RwLock<LiveSnapshot>>,
    latest_json: Arc<RwLock<String>>,
    control: LiveControl,
    guardrails: Guardrails,
    allow_control: bool,
}

impl WebUiHub {
    /// Creates a new live Web UI hub initialized with a default snapshot and cached JSON payload.
    ///
    /// Live load scaling via `/api/control` is permitted only when `allow_control` is `true`, and
    /// is always clamped against `guardrails`.
    pub fn new(control: LiveControl, guardrails: Guardrails, allow_control: bool) -> Self {
        let default_snap = LiveSnapshot::default();
        let default_json =
            serde_json::to_string(&default_snap).unwrap_or_else(|_| "{}".to_string());
        Self {
            latest: Arc::new(RwLock::new(default_snap)),
            latest_json: Arc::new(RwLock::new(default_json)),
            control,
            guardrails,
            allow_control,
        }
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/", get(index_handler))
            .route("/ws/metrics", get(ws_metrics_handler))
            .route("/api/control", post(control_handler))
            .route("/api/bookmark", post(bookmark_handler))
            .with_state(self.clone())
    }

    /// Spawns the live Web UI HTTP/WebSocket server on `addr` until `cancel` fires.
    pub async fn spawn_server(
        &self,
        addr: SocketAddr,
        cancel: CancellationToken,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), CelerError> {
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            CelerError::RuntimeFailure(format!("failed to bind Web UI on {addr}: {e}"))
        })?;
        let bound = listener.local_addr()?;
        let app = self.router();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    cancel.cancelled().await;
                })
                .await;
        });
        Ok((bound, handle))
    }
}

impl MetricsSink for WebUiHub {
    fn on_snapshot(&self, snapshot: &LiveSnapshot) {
        if let Ok(mut guard) = self.latest.write() {
            *guard = snapshot.clone();
        }
        if let Ok(serialized) = serde_json::to_string(snapshot)
            && let Ok(mut jguard) = self.latest_json.write()
        {
            *jguard = serialized;
        }
    }

    fn on_sample(&self, _sample: &RequestSample) {}
    fn on_bookmark(&self, _bookmark: &RunBookmark) {}
}

async fn index_handler() -> Html<&'static str> {
    Html(WEB_UI_HTML)
}

async fn ws_metrics_handler(
    ws: WebSocketUpgrade,
    State(hub): State<WebUiHub>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_client(socket, hub))
}

async fn handle_ws_client(mut socket: WebSocket, hub: WebUiHub) {
    let mut tick = tokio::time::interval(Duration::from_millis(250)); // 4 Hz cadence (see ADR 0010)
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let text = hub
                    .latest_json
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| "{}".to_string());
                if socket.send(Message::Text(text)).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct ControlReq {
    factor: Option<f64>,
    target_rps: Option<f64>,
    target_vus: Option<usize>,
}

#[derive(Serialize)]
struct ApiResponse {
    ok: bool,
    message: String,
}

async fn control_handler(
    State(hub): State<WebUiHub>,
    Json(req): Json<ControlReq>,
) -> (StatusCode, Json<ApiResponse>) {
    if !hub.allow_control {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiResponse {
                ok: false,
                message: "live control disabled (restart with --web-ui-control)".into(),
            }),
        );
    }

    if let Some(rps) = req.target_rps {
        let mut clamped = rps.max(1.0);
        if let Some(max_r) = hub.guardrails.max_rate {
            clamped = clamped.min(max_r);
        }
        hub.control.set_target_rps(clamped);
        return (
            StatusCode::OK,
            Json(ApiResponse {
                ok: true,
                message: format!("target RPS set to {clamped:.1}"),
            }),
        );
    }

    if let Some(vus) = req.target_vus {
        let mut clamped = vus.max(1);
        if let Some(max_c) = hub.guardrails.max_concurrency {
            clamped = clamped.min(max_c);
        }
        hub.control.set_target_vus(clamped);
        return (
            StatusCode::OK,
            Json(ApiResponse {
                ok: true,
                message: format!("target VUs set to {clamped}"),
            }),
        );
    }

    if let Some(factor) = req.factor {
        let cur_rps = hub.control.target_rps();
        if cur_rps > 0.0 {
            let mut next = (cur_rps * factor).max(1.0);
            if let Some(max_r) = hub.guardrails.max_rate {
                next = next.min(max_r);
            }
            hub.control.set_target_rps(next);
            return (
                StatusCode::OK,
                Json(ApiResponse {
                    ok: true,
                    message: format!("scaled RPS to {next:.1}"),
                }),
            );
        }
        let cur_vus = hub.control.target_vus().max(1);
        let mut next = ((cur_vus as f64) * factor).round().max(1.0) as usize;
        if let Some(max_c) = hub.guardrails.max_concurrency {
            next = next.min(max_c);
        }
        hub.control.set_target_vus(next);
        return (
            StatusCode::OK,
            Json(ApiResponse {
                ok: true,
                message: format!("scaled VUs to {next}"),
            }),
        );
    }

    (
        StatusCode::BAD_REQUEST,
        Json(ApiResponse {
            ok: false,
            message: "expected factor, target_rps, or target_vus".into(),
        }),
    )
}

#[derive(Deserialize)]
struct BookmarkReq {
    label: String,
}

async fn bookmark_handler(
    State(hub): State<WebUiHub>,
    Json(req): Json<BookmarkReq>,
) -> (StatusCode, Json<ApiResponse>) {
    let elapsed = hub.latest.read().map(|g| g.elapsed_secs).unwrap_or(0.0);
    let bm = hub.control.add_bookmark(elapsed, req.label);
    (
        StatusCode::OK,
        Json(ApiResponse {
            ok: true,
            message: format!(
                "bookmark '{}' recorded at {:.1}s",
                bm.label, bm.elapsed_secs
            ),
        }),
    )
}
