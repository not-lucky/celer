use celer_core::{
    CelerError, ClientTelemetry, EngineMode, LoadModel, RequestSample, RunMetadata, RunReport,
    ThresholdRule, WorkerModel,
};
use celer_metrics::{MetricsAggregator, WorkerMetrics};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};

/// 6-byte magic header for Celer binary sample streams (`CELER1`).
pub const STREAM_MAGIC: &[u8; 6] = b"CELER1";

/// Stream encoding for `celer attack | celer report | celer plot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEncoding {
    Bin,
    Ndjson,
}

/// Optional stream metadata header emitted at the start of a `celer attack` stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamHeader {
    pub celer_version: String,
    pub started_at: DateTime<Utc>,
    pub target: String,
    pub method: String,
    pub protocol: String,
    pub engine_used: EngineMode,
    pub worker_model: WorkerModel,
    pub workers: usize,
    pub load_model: LoadModel,
    pub co_correction: bool,
}

/// Streaming writer for `celer attack` supporting length-prefixed `postcard` (`CELER1`) and NDJSON.
pub struct SampleStreamWriter<W: Write> {
    writer: W,
    encoding: StreamEncoding,
    scratch: Vec<u8>,
}

impl<W: Write> SampleStreamWriter<W> {
    pub fn new(
        mut writer: W,
        encoding: StreamEncoding,
        header: &StreamHeader,
    ) -> Result<Self, CelerError> {
        match encoding {
            StreamEncoding::Bin => {
                writer.write_all(STREAM_MAGIC)?;
                let hbytes = serde_json::to_vec(header).map_err(|e| {
                    CelerError::RuntimeFailure(format!("failed to encode stream header: {e}"))
                })?;
                let len = u32::try_from(hbytes.len()).map_err(|_| {
                    CelerError::RuntimeFailure("stream header exceeds u32::MAX".into())
                })?;
                writer.write_all(&len.to_le_bytes())?;
                writer.write_all(&hbytes)?;
            }
            StreamEncoding::Ndjson => {
                let mut line = serde_json::to_string(&NdjsonRecord::Header(header.clone()))
                    .map_err(|e| {
                        CelerError::RuntimeFailure(format!(
                            "failed to serialize NDJSON header: {e}"
                        ))
                    })?;
                line.push('\n');
                writer.write_all(line.as_bytes())?;
            }
        }
        Ok(Self {
            writer,
            encoding,
            scratch: Vec::with_capacity(256),
        })
    }

    pub fn write_sample(&mut self, sample: &RequestSample) -> Result<(), CelerError> {
        match self.encoding {
            StreamEncoding::Bin => {
                let mut buf = std::mem::take(&mut self.scratch);
                buf.clear();
                buf.extend_from_slice(&[0u8; 4]);
                self.scratch = postcard::to_extend(sample, buf).map_err(|e| {
                    CelerError::RuntimeFailure(format!("failed to encode sample: {e}"))
                })?;
                let payload_len = self.scratch.len() - 4;
                let len = u32::try_from(payload_len).map_err(|_| {
                    CelerError::RuntimeFailure("sample frame exceeds u32::MAX".into())
                })?;
                self.scratch[..4].copy_from_slice(&len.to_le_bytes());
                self.writer.write_all(&self.scratch)?;
            }
            StreamEncoding::Ndjson => {
                serde_json::to_writer(&mut self.writer, sample).map_err(|e| {
                    CelerError::RuntimeFailure(format!("failed to serialize NDJSON sample: {e}"))
                })?;
                self.writer.write_all(b"\n")?;
            }
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), CelerError> {
        self.writer.flush()?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
enum NdjsonRecord {
    Header(StreamHeader),
}

/// Decoded stream payload containing optional header + all `RequestSample`s.
pub struct DecodedStream {
    pub header: Option<StreamHeader>,
    pub samples: Vec<RequestSample>,
}

/// Auto-detects `CELER1` binary vs NDJSON from any `Read` stream and decodes all samples.
pub fn read_sample_stream<R: Read>(mut reader: R) -> Result<DecodedStream, CelerError> {
    let mut raw = Vec::new();
    reader.read_to_end(&mut raw)?;
    if raw.is_empty() {
        return Err(CelerError::ParseError(
            "empty input stream; expected CELER1 binary or NDJSON sample stream".into(),
        ));
    }

    if raw.starts_with(STREAM_MAGIC) {
        read_binary_stream(&raw[STREAM_MAGIC.len()..])
    } else {
        read_ndjson_stream(raw.as_slice())
    }
}

fn read_binary_stream(mut slice: &[u8]) -> Result<DecodedStream, CelerError> {
    if slice.len() < 4 {
        return Err(CelerError::ParseError(
            "truncated CELER1 binary stream header".into(),
        ));
    }
    let header_len = u32::from_le_bytes(slice[..4].try_into().unwrap()) as usize;
    slice = &slice[4..];
    if slice.len() < header_len {
        return Err(CelerError::ParseError(
            "truncated CELER1 binary header payload".into(),
        ));
    }
    let header: StreamHeader = serde_json::from_slice(&slice[..header_len]).map_err(|e| {
        CelerError::ParseError(format!("failed to decode CELER1 stream header: {e}"))
    })?;
    slice = &slice[header_len..];

    let mut samples = Vec::new();
    while !slice.is_empty() {
        if slice.len() < 4 {
            return Err(CelerError::ParseError(
                "truncated CELER1 sample length prefix".into(),
            ));
        }
        let len = u32::from_le_bytes(slice[..4].try_into().unwrap()) as usize;
        slice = &slice[4..];
        if slice.len() < len {
            return Err(CelerError::ParseError(
                "truncated CELER1 sample frame".into(),
            ));
        }
        let sample: RequestSample = postcard::from_bytes(&slice[..len]).map_err(|e| {
            CelerError::ParseError(format!("failed to decode CELER1 sample frame: {e}"))
        })?;
        samples.push(sample);
        slice = &slice[len..];
    }

    Ok(DecodedStream {
        header: Some(header),
        samples,
    })
}

fn read_ndjson_stream<R: Read>(reader: R) -> Result<DecodedStream, CelerError> {
    let mut header = None;
    let mut samples = Vec::new();
    for (idx, line_res) in BufReader::new(reader).lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if header.is_none()
            && let Ok(NdjsonRecord::Header(h)) = serde_json::from_str::<NdjsonRecord>(trimmed)
        {
            header = Some(h);
            continue;
        }
        let sample: RequestSample = serde_json::from_str(trimmed).map_err(|e| {
            CelerError::ParseError(format!("invalid NDJSON sample at line {}: {e}", idx + 1))
        })?;
        samples.push(sample);
    }
    Ok(DecodedStream { header, samples })
}

/// Aggregates a decoded `celer attack` sample stream into a full versioned `RunReport`.
pub fn aggregate_samples_to_report(
    stream: &DecodedStream,
    thresholds: &[ThresholdRule],
) -> RunReport {
    let enable_co = stream.header.as_ref().is_some_and(|h| h.co_correction)
        || stream
            .samples
            .iter()
            .any(|s| s.scheduled_at_ns > 0 && s.completed_at_ns > s.scheduled_at_ns);

    let min_ns = stream
        .samples
        .iter()
        .map(|s| s.sent_at_ns)
        .min()
        .unwrap_or(0);
    let max_ns = stream
        .samples
        .iter()
        .map(|s| s.completed_at_ns)
        .max()
        .unwrap_or(min_ns);
    let duration_secs = ((max_ns.saturating_sub(min_ns)) as f64 / 1_000_000_000.0).max(1e-6);

    let mut worker = WorkerMetrics::new(0, enable_co, (duration_secs.ceil() as usize).max(1));
    for sample in &stream.samples {
        let sec = (sample.completed_at_ns.saturating_sub(min_ns) / 1_000_000_000) as usize;
        if let Some(err) = sample.error {
            let lat_ns = sample.completed_at_ns.saturating_sub(sample.sent_at_ns);
            worker.record_error(sample.request_id, err, lat_ns, &sample.phases);
        } else if let Some(status) = sample.status_code {
            let raw_ns = sample.completed_at_ns.saturating_sub(sample.sent_at_ns);
            let co_ns = if enable_co {
                Some(
                    sample
                        .completed_at_ns
                        .saturating_sub(sample.scheduled_at_ns),
                )
            } else {
                None
            };
            worker.record_success(
                status,
                raw_ns,
                co_ns,
                None,
                &sample.phases,
                sample.bytes_sent,
                sample.bytes_received,
                sec,
                true,
            );
            if !sample.assertions_passed {
                worker.assertion_failures += 1;
            }
        }
    }

    let now = Utc::now();
    let metadata = match &stream.header {
        Some(h) => RunMetadata {
            celer_version: h.celer_version.clone(),
            started_at: h.started_at,
            finished_at: now,
            target: h.target.clone(),
            method: h.method.clone(),
            protocol: h.protocol.clone(),
            engine_used: h.engine_used,
            worker_model: h.worker_model,
            workers: h.workers,
            load_model: h.load_model.clone(),
            interrupted: false,
        },
        None => RunMetadata {
            celer_version: env!("CARGO_PKG_VERSION").to_string(),
            started_at: now,
            finished_at: now,
            target: "stream".to_string(),
            method: "GET".to_string(),
            protocol: "HTTP/1.1".to_string(),
            engine_used: EngineMode::Auto,
            worker_model: WorkerModel::ThreadPerCore,
            workers: 1,
            load_model: LoadModel::ClosedLoop {
                concurrency: 1,
                think_time: None,
            },
            interrupted: false,
        },
    };

    MetricsAggregator::aggregate(
        &[worker],
        metadata,
        duration_secs,
        ClientTelemetry::default(),
        Vec::new(),
        thresholds,
        false,
        Vec::new(),
    )
}
