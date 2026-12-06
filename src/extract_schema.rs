//! Strict schema types, JSON Schema definitions, trusted `ci-slice` (`ir.v1`) envelope
//! validation, and fail-closed deserialization for `decide extract` (`failure.v1` and `pr.v1`).

use std::fmt;
use std::str::FromStr;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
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
///
/// Deserialization requires all four keys (`error_code`, `primary_file`, `line_number`,
/// `failing_test`) to be explicitly present in JSON (values may be `null`) and rejects
/// unknown or duplicate fields.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct FailureV1 {
    pub error_code: Option<String>,
    pub primary_file: Option<String>,
    pub line_number: Option<u64>,
    pub failing_test: Option<String>,
}

struct FailureV1Visitor;

impl<'de> Visitor<'de> for FailureV1Visitor {
    type Value = FailureV1;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a failure.v1 JSON object with all four required nullable keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut error_code: Option<Option<String>> = None;
        let mut primary_file: Option<Option<String>> = None;
        let mut line_number: Option<Option<u64>> = None;
        let mut failing_test: Option<Option<String>> = None;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "error_code" => {
                    if error_code.is_some() {
                        return Err(de::Error::duplicate_field("error_code"));
                    }
                    error_code = Some(map.next_value()?);
                }
                "primary_file" => {
                    if primary_file.is_some() {
                        return Err(de::Error::duplicate_field("primary_file"));
                    }
                    primary_file = Some(map.next_value()?);
                }
                "line_number" => {
                    if line_number.is_some() {
                        return Err(de::Error::duplicate_field("line_number"));
                    }
                    line_number = Some(map.next_value()?);
                }
                "failing_test" => {
                    if failing_test.is_some() {
                        return Err(de::Error::duplicate_field("failing_test"));
                    }
                    failing_test = Some(map.next_value()?);
                }
                _ => {
                    // Never interpolate arbitrary unknown field names verbatim into diagnostics
                    // so a hostile gateway echoing a credential as a JSON key cannot disclose it.
                    return Err(de::Error::custom(
                        "unexpected unknown field in failure.v1; expected error_code, primary_file, line_number, failing_test",
                    ));
                }
            }
        }

        Ok(FailureV1 {
            error_code: error_code.ok_or_else(|| de::Error::missing_field("error_code"))?,
            primary_file: primary_file.ok_or_else(|| de::Error::missing_field("primary_file"))?,
            line_number: line_number.ok_or_else(|| de::Error::missing_field("line_number"))?,
            failing_test: failing_test.ok_or_else(|| de::Error::missing_field("failing_test"))?,
        })
    }
}

impl<'de> Deserialize<'de> for FailureV1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(FailureV1Visitor)
    }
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

    /// Return `true` when all four fields are `None` (clean / no failure).
    pub const fn is_all_null(&self) -> bool {
        self.error_code.is_none()
            && self.primary_file.is_none()
            && self.line_number.is_none()
            && self.failing_test.is_none()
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct CiSliceStatsWire {
    input_lines: usize,
    input_bytes: usize,
    kept_lines: usize,
    kept_bytes: usize,
    dropped_lines: usize,
    ansi_stripped: bool,
    truncated: bool,
    truncation_reasons: Vec<String>,
    approx_raw_tokens: usize,
    approx_emitted_tokens: usize,
    input_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct CiSliceAnchorWire {
    kind: String,
    line: usize,
    text: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct CiSliceEnvelopeWire {
    schema: String,
    stage0_resolved: bool,
    outcome: String,
    failure: FailureV1,
    stats: CiSliceStatsWire,
    anchors: Vec<CiSliceAnchorWire>,
    window: String,
}

/// Validated outcome of parsing a trusted `--from-ci-slice` (`ir.v1`) envelope.
#[derive(Debug, Clone)]
pub(crate) enum TrustedStage0Outcome {
    /// Envelope is complete, untruncated, consistent, and resolved at Stage-0.
    Resolved(FailureV1),
    /// Envelope is valid `ir.v1` but unresolved or truncated; extract from `window`,
    /// preserving whether Stage-0 already established a non-clean/failure outcome so
    /// downstream extraction cannot contradict it with an all-null "clean" result.
    UnresolvedWindow {
        window: String,
        forbid_all_null: Option<String>,
    },
}

/// Strictly parse and validate a trusted `engram-lens ci-slice` (`ir.v1`) envelope
/// matching the exact producer contract (`engram-lens/src/ci_slice/envelope.rs`).
pub(crate) fn parse_trusted_ci_slice_envelope(raw: &str) -> Result<TrustedStage0Outcome, String> {
    let mut env: CiSliceEnvelopeWire = serde_json::from_str(raw.trim())
        .map_err(|err| format!("invalid ci-slice ir.v1 envelope: {err}"))?;
    if env.schema != "ir.v1" {
        return Err(format!(
            "invalid ci-slice envelope schema {:?}; expected \"ir.v1\"",
            env.schema
        ));
    }
    if env.stats.input_sha256.len() != 64
        || !env
            .stats
            .input_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(
            "invalid ci-slice envelope: stats.input_sha256 must be 64 hex chars".to_owned(),
        );
    }
    if env.stats.truncated && env.stats.truncation_reasons.is_empty() {
        return Err(
            "invalid ci-slice envelope: stats.truncated=true requires non-empty truncation_reasons"
                .to_owned(),
        );
    }
    // Align with `engram-lens ci-slice` producer hints (e.g. `::error file=src/lib.rs,line=0::...`):
    // normalize invalid zero line hints to `None` on unresolved envelopes while preserving strict
    // validation on resolved envelopes and LLM outputs (P2-1).
    if !env.stage0_resolved && env.failure.line_number == Some(0) {
        env.failure.line_number = None;
    }
    env.failure.validate()?;

    let outcome = env.outcome.as_str();
    if !matches!(outcome, "empty" | "clean" | "failure" | "unknown") {
        return Err(format!(
            "invalid ci-slice envelope outcome {outcome:?}; expected empty|clean|failure|unknown"
        ));
    }

    // Apply consistency checks across ALL envelopes (resolved, unresolved, and truncated).
    if matches!(outcome, "clean" | "empty") && !env.failure.is_all_null() {
        return Err(format!(
            "inconsistent ci-slice envelope: outcome={outcome:?} with non-null failure fields"
        ));
    }
    if env.stage0_resolved && outcome == "unknown" {
        return Err(
            "inconsistent ci-slice envelope: stage0_resolved=true with outcome=\"unknown\""
                .to_owned(),
        );
    }
    if env.stage0_resolved && outcome == "failure" && env.failure.is_all_null() {
        return Err(
            "inconsistent ci-slice envelope: stage0_resolved=true with outcome=\"failure\" and all-null failure"
                .to_owned(),
        );
    }

    if env.stage0_resolved && !env.stats.truncated {
        return Ok(TrustedStage0Outcome::Resolved(env.failure));
    }

    let forbid_all_null = if outcome == "failure" {
        Some(
            "contradictory all-null extraction result: Stage-0 ci-slice already established outcome=\"failure\" (fail-closed)"
                .to_owned(),
        )
    } else if env.stats.truncated {
        Some(format!(
            "cannot certify clean all-null result from truncated ci-slice envelope (outcome={outcome:?}, reasons={:?})",
            env.stats.truncation_reasons
        ))
    } else {
        None
    };

    if env.window.trim().is_empty() {
        return Err(
            "ci-slice envelope is unresolved/truncated and contains an empty window".to_owned(),
        );
    }
    Ok(TrustedStage0Outcome::UnresolvedWindow {
        window: env.window,
        forbid_all_null,
    })
}

/// Strictly deserialize and validate JSON text against `failure.v1` or `pr.v1`.
pub fn parse_strict_data(schema: ExtractSchema, raw_json: &str) -> Result<ExtractedData, String> {
    let trimmed = raw_json.trim();
    match schema {
        ExtractSchema::FailureV1 => {
            let parsed: FailureV1 = serde_json::from_str(trimmed).map_err(|_| {
                "strict failure.v1 validation failed: invalid schema or JSON payload".to_owned()
            })?;
            parsed.validate()?;
            Ok(ExtractedData::Failure(parsed))
        }
        ExtractSchema::PrV1 => {
            let parsed: PrV1 = serde_json::from_str(trimmed).map_err(|_| {
                "strict pr.v1 validation failed: invalid schema or JSON payload".to_owned()
            })?;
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
