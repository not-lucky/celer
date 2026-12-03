use celer_core::{CelerError, Reporter, RunReport};
use schemars::schema_for;
use std::io::Write;

/// Versioned JSON (`schema_version: 1`) reporter.
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonReporter {
    pub pretty: bool,
}

impl JsonReporter {
    pub fn pretty() -> Self {
        Self { pretty: true }
    }

    pub fn compact() -> Self {
        Self { pretty: false }
    }
}

impl Reporter for JsonReporter {
    fn format_name(&self) -> &'static str {
        "json"
    }

    fn write_report(&self, report: &RunReport, out: &mut dyn Write) -> Result<(), CelerError> {
        if self.pretty {
            serde_json::to_writer_pretty(&mut *out, report).map_err(|e| {
                CelerError::RuntimeFailure(format!("JSON serialization error: {e}"))
            })?;
        } else {
            serde_json::to_writer(&mut *out, report).map_err(|e| {
                CelerError::RuntimeFailure(format!("JSON serialization error: {e}"))
            })?;
        }
        writeln!(out)?;
        Ok(())
    }
}

/// Generates the Draft 2020-12 JSON Schema for `RunReport` (`schema_version: 1`).
pub fn generate_json_schema() -> Result<String, CelerError> {
    let schema = schema_for!(RunReport);
    serde_json::to_string_pretty(&schema)
        .map_err(|e| CelerError::RuntimeFailure(format!("JSON Schema serialization error: {e}")))
}
