use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Deterministic semantic exit codes per spec 07-cli-and-configuration.md.
pub const EXIT_OK: i32 = 0;
pub const EXIT_RUNTIME_ERROR: i32 = 1;
pub const EXIT_USAGE_OR_GUARDRAIL: i32 = 2;
pub const EXIT_INTERRUPTED: i32 = 3;
pub const EXIT_GATE_FAILED: i32 = 4;

/// Mutually exclusive transport error categories per spec 03-transport-engine.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportErrorKind {
    DnsError,
    TcpRefused,
    TcpReset,
    TlsError,
    Timeout,
    ProtocolError,
    LocalResourceError,
    CancelledOnDrain,
}

impl std::fmt::Display for TransportErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DnsError => write!(f, "dns_error"),
            Self::TcpRefused => write!(f, "tcp_refused"),
            Self::TcpReset => write!(f, "tcp_reset"),
            Self::TlsError => write!(f, "tls_error"),
            Self::Timeout => write!(f, "timeout"),
            Self::ProtocolError => write!(f, "protocol_error"),
            Self::LocalResourceError => write!(f, "local_resource_error"),
            Self::CancelledOnDrain => write!(f, "cancelled_on_drain"),
        }
    }
}

/// Top-level error hierarchy for Celer with deterministic exit code mapping.
#[derive(Debug, Error)]
pub enum CelerError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("parse error: {0}")]
    ParseError(String),

    #[error("guardrail violation: {0}")]
    GuardrailViolation(String),

    #[error("runtime failure: {0}")]
    RuntimeFailure(String),

    #[error("zero responses received from target")]
    ZeroResponses,

    #[error("interrupted by user signal")]
    Interrupted,

    #[error("threshold gate failed: {0}")]
    ThresholdFailed(String),

    #[error("statistical regression detected: {0}")]
    RegressionDetected(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl CelerError {
    /// Maps each error variant to its deterministic CLI exit code (`0`–`4`).
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidConfig(_) | Self::ParseError(_) | Self::GuardrailViolation(_) => {
                EXIT_USAGE_OR_GUARDRAIL
            }
            Self::RuntimeFailure(_) | Self::ZeroResponses | Self::Io(_) => EXIT_RUNTIME_ERROR,
            Self::Interrupted => EXIT_INTERRUPTED,
            Self::ThresholdFailed(_) | Self::RegressionDetected(_) => EXIT_GATE_FAILED,
        }
    }
}
