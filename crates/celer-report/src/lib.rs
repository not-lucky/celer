#![forbid(unsafe_code)]

pub mod compare_fmt;
pub mod csv_export;
pub mod curl_export;
pub mod history;
pub mod html;
pub mod json;
pub mod junit;
pub mod markdown;
pub mod prometheus;
pub mod stream;
pub mod text;

pub use compare_fmt::{CompareFormat, write_comparison};
pub use csv_export::CsvReporter;
pub use curl_export::{format_curl_command, format_curl_from_record};
pub use history::{DEFAULT_HISTORY_RETENTION, HistoryEntry, HistoryStore};
pub use html::HtmlReporter;
pub use json::{JsonReporter, generate_json_schema};
pub use junit::JunitReporter;
pub use markdown::MarkdownReporter;
pub use prometheus::PrometheusExporter;
pub use stream::{
    DecodedStream, STREAM_MAGIC, SampleStreamWriter, StreamEncoding, StreamHeader,
    aggregate_samples_to_report, read_sample_stream,
};
pub use text::{TextReporter, write_dry_run_plan, write_text_report};

use celer_core::{CelerError, Reporter, RunReport};
use std::io::Write;

/// Output report format selector shared by CLI subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Text,
    Json,
    Csv,
    Markdown,
    Junit,
    Html,
}

/// Writes a `RunReport` in the requested format.
pub fn write_formatted_report(
    report: &RunReport,
    format: ReportFormat,
    redact_secrets: bool,
    out: &mut dyn Write,
) -> Result<(), CelerError> {
    match format {
        ReportFormat::Text => TextReporter.write_report(report, out),
        ReportFormat::Json => JsonReporter::pretty().write_report(report, out),
        ReportFormat::Csv => CsvReporter.write_report(report, out),
        ReportFormat::Markdown => MarkdownReporter.write_report(report, out),
        ReportFormat::Junit => JunitReporter.write_report(report, out),
        ReportFormat::Html => HtmlReporter { redact_secrets }.write_report(report, out),
    }
}
