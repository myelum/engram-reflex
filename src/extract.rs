//! Strict ZDR structured extraction (`decide extract --schema failure.v1|pr.v1`).
//!
//! Pipeline order (D916, D917, D919):
//! 1. If input is an `engram-lens ci-slice` (`ir.v1`) JSON envelope with
//!    `stage0_resolved: true` (for `failure.v1`), validate and short-circuit in `<2ms`
//!    with zero network calls.
//! 2. Check zero-egress policy (`--offline`, `DECIDE_OFFLINE=1`, `.engram/no-egress`)
//!    *before* reading API keys, DNS, or opening sockets; run deterministic 0-MB Rust parser.
//! 3. Online: POST capability-aware strict ZDR JSON-Schema request to OpenRouter
//!    `/api/v1/chat/completions` (`openai/gpt-6-luna` -> `anthropic/claude-haiku-5.5`),
//!    validating output strictly against compiled Rust structs before returning (fail closed
//!    on malformed/wrong-type model output; deterministic Rust fallback on transport/429/timeout).

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::Client;
use crate::extract_offline::{extract_failure_v1_offline, extract_pr_v1_offline};
pub use crate::extract_schema::{
    ExtractSchema, ExtractedData, FailureV1, PrV1, json_schema_for, parse_strict_data,
};
use crate::extract_schema::{inspect_ci_slice_envelope, system_prompt_for};
use crate::param_profiles::{
    DECIDE_EXTRACT_MODEL_ENV, DEFAULT_EXTRACT_FALLBACK_MODEL, DEFAULT_EXTRACT_MODEL,
    build_zdr_chat_payload, resolve_env_model_with,
};
use crate::wire::extract_error_message;
use crate::workflows::truncate_chars_owned;

/// Default online timeout cap for `decide extract` (D917).
pub const DEFAULT_EXTRACT_TIMEOUT_MS: u64 = 1500;

/// Maximum input characters forwarded to OpenRouter extraction.
pub const MAX_EXTRACT_INPUT_CHARS: usize = 32_000;

/// Execution backend that produced an `ExtractResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractBackend {
    Stage0Passthrough,
    OpenrouterZdr,
    OfflineRust,
}

/// Runtime options for `extract`.
#[derive(Debug, Clone, Default)]
pub struct ExtractOptions {
    pub model: Option<String>,
    pub fallback_model: Option<String>,
    pub timeout_ms: Option<u64>,
    pub offline: bool,
}

/// Typed result envelope emitted by `decide extract`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractResult {
    pub ok: bool,
    pub schema: ExtractSchema,
    pub data: ExtractedData,
    pub backend: ExtractBackend,
    pub model: Option<String>,
    pub stage0_resolved: bool,
    pub fallback_used: bool,
    pub offline: bool,
    pub latency_ms: u64,
    pub raw_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

enum CallFailure {
    SchemaInvalid(String),
    Upstream { retryable: bool, message: String },
}

struct ResultMeta {
    schema: ExtractSchema,
    backend: ExtractBackend,
    model: Option<String>,
    stage0_resolved: bool,
    fallback_used: bool,
    offline: bool,
    started: Instant,
    raw_bytes: usize,
    error: Option<String>,
}

fn finish_result(data: ExtractedData, meta: ResultMeta) -> ExtractResult {
    ExtractResult {
        ok: true,
        schema: meta.schema,
        data,
        backend: meta.backend,
        model: meta.model,
        stage0_resolved: meta.stage0_resolved,
        fallback_used: meta.fallback_used,
        offline: meta.offline,
        latency_ms: elapsed_millis(meta.started),
        raw_bytes: meta.raw_bytes,
        error: meta.error,
    }
}

/// Extract structured `failure.v1` or `pr.v1` JSON from raw logs, diffs, or `ci-slice` IR.
pub fn extract(
    client: &Client,
    schema: ExtractSchema,
    raw_input: &str,
    opts: &ExtractOptions,
) -> Result<ExtractResult, String> {
    let started = Instant::now();
    if raw_input.trim().is_empty() {
        return Err("extract input cannot be empty".to_owned());
    }
    let raw_bytes = raw_input.len();
    let is_offline = client.is_offline() || opts.offline;

    let mut effective_text = raw_input.to_owned();
    if let Some(env) = inspect_ci_slice_envelope(raw_input)? {
        if schema == ExtractSchema::FailureV1 && env.stage0_resolved {
            let failure_val = env.failure_value.ok_or_else(|| {
                "stage0_resolved ci-slice envelope missing 'failure' object".to_owned()
            })?;
            let parsed: FailureV1 = serde_json::from_value(failure_val)
                .map_err(|err| format!("stage0_resolved failure.v1 schema error: {err}"))?;
            parsed.validate()?;
            return Ok(finish_result(
                ExtractedData::Failure(parsed),
                ResultMeta {
                    schema,
                    backend: ExtractBackend::Stage0Passthrough,
                    model: None,
                    stage0_resolved: true,
                    fallback_used: false,
                    offline: is_offline,
                    started,
                    raw_bytes,
                    error: None,
                },
            ));
        }
        if let Some(window) = env.window
            && !window.trim().is_empty()
        {
            effective_text = window;
        }
    }

    // Zero-egress check strictly BEFORE resolving API keys, DNS, or opening sockets.
    if is_offline {
        let data = run_offline_extractor(schema, &effective_text)?;
        return Ok(finish_result(
            data,
            ResultMeta {
                schema,
                backend: ExtractBackend::OfflineRust,
                model: None,
                stage0_resolved: false,
                fallback_used: false,
                offline: true,
                started,
                raw_bytes,
                error: None,
            },
        ));
    }

    execute_online_extract(client, schema, &effective_text, opts, started, raw_bytes)
}

fn execute_online_extract(
    client: &Client,
    schema: ExtractSchema,
    effective_text: &str,
    opts: &ExtractOptions,
    started: Instant,
    raw_bytes: usize,
) -> Result<ExtractResult, String> {
    let timeout_ms = opts.timeout_ms.unwrap_or(DEFAULT_EXTRACT_TIMEOUT_MS);
    if timeout_ms == 0 {
        return Err("timeout_ms must be positive".to_owned());
    }
    let timeout = Duration::from_millis(timeout_ms);
    let primary_model = resolve_env_model_with(
        opts.model.as_deref(),
        DECIDE_EXTRACT_MODEL_ENV,
        DEFAULT_EXTRACT_MODEL,
        |name| std::env::var(name).ok(),
    );
    let fallback_model = if opts.model.is_some() {
        None
    } else {
        let fb = opts
            .fallback_model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_EXTRACT_FALLBACK_MODEL);
        (fb != primary_model).then(|| fb.to_owned())
    };

    let (bounded, _) = truncate_chars_owned(effective_text, MAX_EXTRACT_INPUT_CHARS);
    match call_openrouter_extract(client, schema, &bounded, &primary_model, timeout) {
        Ok((data, resolved_model)) => Ok(finish_result(
            data,
            ResultMeta {
                schema,
                backend: ExtractBackend::OpenrouterZdr,
                model: Some(resolved_model),
                stage0_resolved: false,
                fallback_used: false,
                offline: false,
                started,
                raw_bytes,
                error: None,
            },
        )),
        Err(CallFailure::SchemaInvalid(err)) => Err(err),
        Err(CallFailure::Upstream { retryable, message }) => {
            let mut combined_err = message;
            if retryable && let Some(fb_model) = fallback_model {
                match call_openrouter_extract(client, schema, &bounded, &fb_model, timeout) {
                    Ok((data, resolved_model)) => {
                        return Ok(finish_result(
                            data,
                            ResultMeta {
                                schema,
                                backend: ExtractBackend::OpenrouterZdr,
                                model: Some(resolved_model),
                                stage0_resolved: false,
                                fallback_used: true,
                                offline: false,
                                started,
                                raw_bytes,
                                error: Some(combined_err),
                            },
                        ));
                    }
                    Err(CallFailure::SchemaInvalid(err)) => return Err(err),
                    Err(CallFailure::Upstream {
                        message: fb_msg, ..
                    }) => combined_err = format!("{combined_err}; fallback failed: {fb_msg}"),
                }
            }
            let data = run_offline_extractor(schema, effective_text)?;
            Ok(finish_result(
                data,
                ResultMeta {
                    schema,
                    backend: ExtractBackend::OfflineRust,
                    model: None,
                    stage0_resolved: false,
                    fallback_used: true,
                    offline: false,
                    started,
                    raw_bytes,
                    error: Some(combined_err),
                },
            ))
        }
    }
}

fn run_offline_extractor(schema: ExtractSchema, text: &str) -> Result<ExtractedData, String> {
    match schema {
        ExtractSchema::FailureV1 => {
            let data = extract_failure_v1_offline(text);
            data.validate()?;
            Ok(ExtractedData::Failure(data))
        }
        ExtractSchema::PrV1 => {
            let data = extract_pr_v1_offline(text);
            data.validate()?;
            Ok(ExtractedData::Pr(data))
        }
    }
}

fn call_openrouter_extract(
    client: &Client,
    schema: ExtractSchema,
    text: &str,
    model: &str,
    timeout: Duration,
) -> Result<(ExtractedData, String), CallFailure> {
    let payload = build_zdr_chat_payload(
        model,
        system_prompt_for(schema),
        text,
        schema.wire_schema_name(),
        json_schema_for(schema),
    );
    let body = serde_json::to_vec(&payload).map_err(|err| CallFailure::Upstream {
        retryable: false,
        message: format!("failed to serialize extract request: {err}"),
    })?;

    let (status, raw_bytes) =
        client
            .post_openrouter_chat(&body, timeout)
            .map_err(|err| CallFailure::Upstream {
                retryable: is_retryable_transport_error(&err),
                message: err,
            })?;

    if !(200..300).contains(&status) {
        let retryable = status == 429 || (500..600).contains(&status);
        return Err(CallFailure::Upstream {
            retryable,
            message: extract_error_message(status, &raw_bytes),
        });
    }

    parse_chat_completion_strict(schema, model, &raw_bytes).map_err(CallFailure::SchemaInvalid)
}

fn parse_chat_completion_strict(
    schema: ExtractSchema,
    requested_model: &str,
    raw_bytes: &[u8],
) -> Result<(ExtractedData, String), String> {
    let envelope: Value = serde_json::from_slice(raw_bytes)
        .map_err(|err| format!("invalid OpenRouter chat JSON response: {err}"))?;
    let resolved_model = envelope
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(requested_model)
        .to_owned();
    let content = envelope
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "OpenRouter response missing choices[0].message.content string".to_owned()
        })?;

    let data = parse_strict_data(schema, content)?;
    Ok((data, resolved_model))
}

fn is_retryable_transport_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("timed out") || lower.contains("network error")
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
