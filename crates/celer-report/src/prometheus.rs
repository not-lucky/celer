use axum::Router;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use celer_core::{CelerError, LiveSnapshot, MetricsSink, RequestSample, RunBookmark};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Live Prometheus `/metrics` exporter updated off the hot path via `MetricsSink`.
#[derive(Debug, Clone, Default)]
pub struct PrometheusExporter {
    latest: Arc<RwLock<LiveSnapshot>>,
}

impl PrometheusExporter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Renders the latest `LiveSnapshot` in Prometheus text exposition format (0.0.4).
    pub fn render_metrics(&self) -> String {
        let s = self.latest.read().map(|g| g.clone()).unwrap_or_default();
        format!(
            "# HELP celer_requests_total Total completed HTTP requests.\n\
             # TYPE celer_requests_total counter\n\
             celer_requests_total {}\n\
             # HELP celer_errors_total Total failed HTTP requests.\n\
             # TYPE celer_errors_total counter\n\
             celer_errors_total {}\n\
             # HELP celer_rps_current Current interval requests per second.\n\
             # TYPE celer_rps_current gauge\n\
             celer_rps_current {:.3}\n\
             # HELP celer_latency_ms Observed latency quantiles in milliseconds.\n\
             # TYPE celer_latency_ms gauge\n\
             celer_latency_ms{{quantile=\"0.5\"}} {:.4}\n\
             celer_latency_ms{{quantile=\"0.95\"}} {:.4}\n\
             celer_latency_ms{{quantile=\"0.99\"}} {:.4}\n\
             # HELP celer_active_connections Active outbound connections.\n\
             # TYPE celer_active_connections gauge\n\
             celer_active_connections {}\n\
             # HELP celer_generator_saturated Whether client generator saturation is detected (1=yes, 0=no).\n\
             # TYPE celer_generator_saturated gauge\n\
             celer_generator_saturated {}\n",
            s.total_requests,
            s.error_count,
            s.interval_rps,
            s.p50_ms,
            s.p95_ms,
            s.p99_ms,
            s.active_connections,
            u8::from(s.generator_saturated),
        )
    }

    /// Spawns the `/metrics` HTTP listener on `addr` until `cancel` fires.
    /// Returns the bound `SocketAddr` (supports port `0` for tests).
    pub async fn spawn_server(
        &self,
        addr: SocketAddr,
        cancel: CancellationToken,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), CelerError> {
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            CelerError::RuntimeFailure(format!("failed to bind Prometheus metrics on {addr}: {e}"))
        })?;
        let bound = listener.local_addr()?;
        let state = self.clone();
        let app = Router::new()
            .route("/metrics", get(metrics_handler))
            .with_state(state);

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

async fn metrics_handler(State(exporter): State<PrometheusExporter>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        exporter.render_metrics(),
    )
}

impl MetricsSink for PrometheusExporter {
    fn on_snapshot(&self, snapshot: &LiveSnapshot) {
        if let Ok(mut guard) = self.latest.write() {
            *guard = snapshot.clone();
        }
    }

    fn on_sample(&self, _sample: &RequestSample) {}
    fn on_bookmark(&self, _bookmark: &RunBookmark) {}
}
