//! Strict schema types, JSON Schema definitions, `ci-slice` envelope inspection, and
//! fail-closed validation for `decide extract` (`failure.v1` and `pr.v1`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Supported extraction schemas for `decide extract`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExtractSchema {
    #[serde(rename = "failure.v1")]
    FailureV1,
    #[serde(rename = "pr.v1")]
    PrV1,
}

impl ExtractSchema {
    /// Canonical wire name of the schema (`"failure.v1"` or `"pr.v1"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailureV1 => "failure.v1",
            Self::PrV1 => "pr.v1",
        }
    }

    /// OpenRouter `response_format.json_schema.name` identifier.
    pub const fn wire_schema_name(self) -> &'static str {
        match self {
            Self::FailureV1 => "failure_v1",
            Self::PrV1 => "pr_v1",
        }
    }
}

impl fmt::Display for ExtractSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExtractSchema {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "failure.v1" | "failure_v1" => Ok(Self::FailureV1),
            "pr.v1" | "pr_v1" => Ok(Self::PrV1),
            other => Err(format!(
                "unsupported extract schema {other:?}; expected 'failure.v1' or 'pr.v1'"
            )),
        }
    }
}

/// Strictly validated `failure.v1` extraction output.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureV1 {
    pub error_code: Option<String>,
    pub primary_file: Option<String>,
    pub line_number: Option<u64>,
    pub failing_test: Option<String>,
}

impl FailureV1 {
    /// Enforce domain invariants beyond JSON typing (fail closed on zero line numbers).
    pub fn validate(&self) -> Result<(), String> {
        if self.line_number == Some(0) {
            return Err(
                "failure.v1 validation failed: line_number must be >= 1 or null".to_owned(),
            );
        }
        Ok(())
    }
}

/// Strictly validated `pr.v1` extraction output.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrV1 {
    pub touched_crates: Vec<String>,
    pub uses_unsafe_ffi: bool,
    pub requires_windows_test: bool,
    pub breaking_api_change: bool,
}

impl PrV1 {
    /// Enforce domain invariants on extracted crate list.
    pub fn validate(&self) -> Result<(), String> {
        if self.touched_crates.iter().any(|c| c.trim().is_empty()) {
            return Err("pr.v1 validation failed: touched_crates contains empty entry".to_owned());
        }
        Ok(())
    }
}

/// Polymorphic strictly-validated extraction data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExtractedData {
    Failure(FailureV1),
    Pr(PrV1),
}

/// Parsed view of an `engram-lens ci-slice` (`ir.v1`) JSON document.
#[derive(Debug, Clone)]
pub(crate) struct CiSliceEnvelope {
    pub(crate) stage0_resolved: bool,
    pub(crate) failure_value: Option<Value>,
    pub(crate) window: Option<String>,
}

/// Inspect `raw` for an `engram-lens ci-slice` (`ir.v1`) JSON envelope.
pub(crate) fn inspect_ci_slice_envelope(raw: &str) -> Result<Option<CiSliceEnvelope>, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') {
        return Ok(None);
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) else {
        return Ok(None);
    };
    let is_ir_v1 = map
        .get("schema")
        .and_then(Value::as_str)
        .is_some_and(|s| s == "ir.v1");
    let has_stage0 = map.contains_key("stage0_resolved");
    if !is_ir_v1 && !has_stage0 {
        return Ok(None);
    }
    let stage0_resolved = map
        .get("stage0_resolved")
        .and_then(Value::as_bool)
        .ok_or_else(|| "ci-slice ir.v1 envelope missing boolean 'stage0_resolved'".to_owned())?;
    Ok(Some(CiSliceEnvelope {
        stage0_resolved,
        failure_value: map.get("failure").cloned(),
        window: map.get("window").and_then(Value::as_str).map(str::to_owned),
    }))
}

/// Strictly deserialize and validate JSON text against `failure.v1` or `pr.v1`.
pub fn parse_strict_data(schema: ExtractSchema, raw_json: &str) -> Result<ExtractedData, String> {
    let trimmed = raw_json.trim();
    match schema {
        ExtractSchema::FailureV1 => {
            let parsed: FailureV1 = serde_json::from_str(trimmed)
                .map_err(|err| format!("strict failure.v1 validation failed: {err}"))?;
            parsed.validate()?;
            Ok(ExtractedData::Failure(parsed))
        }
        ExtractSchema::PrV1 => {
            let parsed: PrV1 = serde_json::from_str(trimmed)
                .map_err(|err| format!("strict pr.v1 validation failed: {err}"))?;
            parsed.validate()?;
            Ok(ExtractedData::Pr(parsed))
        }
    }
}

/// Return the strict system prompt for OpenRouter ZDR extraction.
pub(crate) fn system_prompt_for(schema: ExtractSchema) -> &'static str {
    match schema {
        ExtractSchema::FailureV1 => {
            "Extract the primary compiler or test failure into the failure.v1 JSON schema. \
             Ignore harmless compiler warnings in passing/green logs: if there is no actual \
             failure or error, return null for all four fields."
        }
        ExtractSchema::PrV1 => {
            "Extract PR change metadata into the pr.v1 JSON schema: touched_crates (unique crate \
             names), uses_unsafe_ffi (boolean), requires_windows_test (boolean), and \
             breaking_api_change (boolean)."
        }
    }
}

/// Return the strict JSON Schema object for OpenRouter `response_format`.
pub fn json_schema_for(schema: ExtractSchema) -> Value {
    match schema {
        ExtractSchema::FailureV1 => json!({
            "type": "object",
            "properties": {
                "error_code": { "type": ["string", "null"] },
                "primary_file": { "type": ["string", "null"] },
                "line_number": { "type": ["integer", "null"] },
                "failing_test": { "type": ["string", "null"] }
            },
            "required": ["error_code", "primary_file", "line_number", "failing_test"],
            "additionalProperties": false
        }),
        ExtractSchema::PrV1 => json!({
            "type": "object",
            "properties": {
                "touched_crates": {
                    "type": "array",
                    "items": { "type": "string" }
                },
                "uses_unsafe_ffi": { "type": "boolean" },
                "requires_windows_test": { "type": "boolean" },
                "breaking_api_change": { "type": "boolean" }
            },
            "required": [
                "touched_crates",
                "uses_unsafe_ffi",
                "requires_windows_test",
                "breaking_api_change"
            ],
            "additionalProperties": false
        }),
    }
}
