pub mod curl;
pub mod detect;
pub mod eval;
pub mod feeder;
pub mod hurl;
pub mod lua_script;
pub mod openapi;
pub mod replay;
pub mod targets;
pub mod template;
pub mod yaml_workflow;

pub use curl::{ParsedCurl, parse_curl_command};
pub use detect::{DetectedInput, detect_input, read_clipboard_paste};
pub use eval::{
    AssertionKind, CaptureKind, CompiledAssertion, CompiledCapture, JsonPathToken, ResponseView,
    eval_jsonpath, parse_jsonpath,
};
pub use feeder::{FeederBinding, FeederFormat, FeederStrategy, MmapFeeder};
pub use hurl::parse_hurl_spec;
pub use openapi::{OpenApiOverrides, parse_openapi_spec};
pub use replay::{ParsedReplay, ReplayEntry, parse_access_log};
pub use targets::{UrlOrder, parse_siege_urls, parse_vegeta_targets};
pub use template::{
    AliasTable, SlotValue, VarTable, compile_template, has_placeholders, render_template,
    render_template_slots,
};
pub use yaml_workflow::{LoadedWorkflow, parse_yaml_workflow};

use celer_core::{CelerError, ScenarioLoader, ScenarioPlan, ScenarioSource};

/// Default `ScenarioLoader` implementation supporting URLs, `curl`, YAML workflows, `.hurl`, and OpenAPI 3.x.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultScenarioLoader;

impl ScenarioLoader for DefaultScenarioLoader {
    fn load(&self, source: &ScenarioSource) -> Result<ScenarioPlan, CelerError> {
        match source {
            ScenarioSource::Url {
                method,
                url,
                headers,
                body,
                keep_alive,
            } => ScenarioPlan::single_request(
                method.clone(),
                url.clone(),
                headers.clone(),
                body.clone(),
                *keep_alive,
            ),
            ScenarioSource::CurlCommand(cmd) => Ok(parse_curl_command(cmd, true)?.plan),
            ScenarioSource::FilePath(path) => {
                let raw = std::fs::read_to_string(path).map_err(|e| {
                    CelerError::InvalidConfig(format!(
                        "failed to read scenario '{}': {e}",
                        path.display()
                    ))
                })?;
                match detect_input(&path.to_string_lossy())? {
                    DetectedInput::Hurl(_) => Ok(parse_hurl_spec(&raw, true)?.0),
                    DetectedInput::OpenApi(_) => parse_openapi_spec(&raw, None, None, None, true),
                    DetectedInput::YamlWorkflow(_) => {
                        Ok(parse_yaml_workflow(&raw, path.parent(), true)?.plan)
                    }
                    other => Err(CelerError::InvalidConfig(format!(
                        "unsupported scenario file type {other:?} for ScenarioLoader::load"
                    ))),
                }
            }
        }
    }
}
