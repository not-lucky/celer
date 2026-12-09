use celer_core::{CelerError, LiveSnapshot, RunConfig, RunReport, ScenarioPlan};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum allowed control-plane frame size (64 MiB).
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Messages sent from a worker node to the coordinator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerMsg {
    Hello {
        worker_id: String,
        hostname: String,
        physical_cores: usize,
        supports_io_uring: bool,
        local_ips: Vec<String>,
        memory_bytes: u64,
        celer_version: String,
        token: Option<String>,
    },
    ClockPong {
        seq: u32,
        sent_utc_ns: i64,
        worker_utc_ns: i64,
    },
    Ready {
        worker_id: String,
    },
    Rejected {
        worker_id: String,
        reason: String,
    },
    LiveUpdate {
        worker_id: String,
        snapshot: LiveSnapshot,
    },
    Heartbeat {
        worker_id: String,
        utc_ns: i64,
    },
    FinalReport {
        worker_id: String,
        report: Box<RunReport>,
    },
    Error {
        worker_id: String,
        message: String,
    },
}

/// Messages sent from the coordinator to a worker node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoordinatorMsg {
    Welcome {
        worker_index: usize,
        total_workers: usize,
    },
    Reject {
        reason: String,
    },
    ClockPing {
        seq: u32,
        sent_utc_ns: i64,
    },
    StartPlan {
        config: Box<RunConfig>,
        plan: Box<ScenarioPlan>,
        /// Raw request body bytes per `[scenario_idx][step_idx]` since `ScenarioStep::body` is `#[serde(skip)]`.
        #[serde(default)]
        step_bodies: Vec<Vec<Vec<u8>>>,
        worker_index: usize,
        total_workers: usize,
    },
    Go {
        start_at_utc_ns: i64,
    },
    AdjustLoad {
        target_rps: f64,
        target_vus: usize,
    },
    Abort {
        reason: String,
    },
}

/// Writes a length-prefixed JSON control-plane frame.
pub async fn send_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), CelerError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg).map_err(|e| {
        CelerError::RuntimeFailure(format!("cluster frame serialization error: {e}"))
    })?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(CelerError::RuntimeFailure(
            "cluster control frame exceeds 64 MiB limit".into(),
        ));
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a length-prefixed JSON control-plane frame (`Ok(None)` on clean EOF).
pub async fn recv_frame<R, T>(reader: &mut R) -> Result<Option<T>, CelerError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(CelerError::Io(e)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(CelerError::RuntimeFailure(format!(
            "cluster frame too large ({len} bytes)"
        )));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let msg: T = serde_json::from_slice(&payload)
        .map_err(|e| CelerError::ParseError(format!("cluster frame deserialization error: {e}")))?;
    Ok(Some(msg))
}

/// Constant-time token comparison to avoid timing side-channels on cluster auth.
pub fn tokens_match(expected: Option<&str>, provided: Option<&str>) -> bool {
    match (expected, provided) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(a), Some(b)) => {
            let ab = a.as_bytes();
            let bb = b.as_bytes();
            if ab.len() != bb.len() {
                return false;
            }
            let mut diff = 0u8;
            for (&x, &y) in ab.iter().zip(bb.iter()) {
                diff |= x ^ y;
            }
            diff == 0
        }
    }
}

/// Checks major.minor semantic version compatibility (see ADR 0009).
pub fn versions_compatible(coord: &str, worker: &str) -> bool {
    let parse_mm = |v: &str| -> Option<(u64, u64)> {
        let mut parts = v.trim().split('.');
        let maj = parts.next()?.parse().ok()?;
        let min = parts.next()?.parse().ok()?;
        Some((maj, min))
    };
    match (parse_mm(coord), parse_mm(worker)) {
        (Some(a), Some(b)) => a == b,
        _ => coord == worker,
    }
}

/// Current UTC epoch time in nanoseconds.
pub fn now_utc_ns() -> i64 {
    chrono::Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or_else(|| chrono::Utc::now().timestamp_millis() * 1_000_000)
}
