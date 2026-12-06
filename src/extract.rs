//! Strict ZDR structured extraction (`decide extract --schema failure.v1|pr.v1`).
//!
//! Pipeline order (D916, D917, D919):
//! 1. Enforce `MAX_EXTRACT_RAW_BYTES` before cloning or JSON parsing (P2-9).
//! 2. Only when `opts.from_ci_slice` is explicitly enabled (trusted Stage-0 provenance, P1-4),
//!    validate the complete `ir.v1` envelope (`schema`, `outcome`, `stats.truncated`, all 4
//!    `failure` keys) and short-circuit untruncated resolved envelopes in `<2ms` (`0` sockets).
//! 3. Check zero-egress policy (`--offline`, `DECIDE_OFFLINE=1`, `.engram/no-egress`)
//!    *before* reading API keys, DNS, or opening sockets; run deterministic 0-MB Rust parser.
//! 4. Online: POST capability-aware strict ZDR JSON-Schema request to OpenRouter
//!    `/api/v1/chat/completions` (`openai/gpt-6-luna` -> `anthropic/claude-haiku-5.5`) under
//!    ONE shared wall-clock deadline (`1500ms` default, P2-10), failing closed on malformed or
//!    wrong-type model output (P1-5) and falling back to deterministic Rust on upstream outage.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::{ChatHttpOutcome, Client, is_retryable_status};
use crate::extract_offline::{extract_failure_v1_offline, extract_pr_v1_offline};
pub use crate::extract_schema::{
    ExtractSchema, ExtractedData, FailureV1, PrV1, json_schema_for, parse_strict_data,
};
use crate::extract_schema::{
    TrustedStage0Outcome, parse_trusted_ci_slice_envelope, system_prompt_for,
};
use crate::param_profiles::{
    DECIDE_EXTRACT_MODEL_ENV, DEFAULT_EXTRACT_FALLBACK_MODEL, DEFAULT_EXTRACT_MODEL,
    build_zdr_chat_payload, resolve_env_model_with,
};
use crate::workflows::truncate_chars_owned;

/// Default online wall-clock timeout cap across all attempts for `decide extract` (D917).
pub const DEFAULT_EXTRACT_TIMEOUT_MS: u64 = 1500;

/// Maximum raw input bytes accepted before cloning or parsing (2 MiB, P2-9).
pub const MAX_EXTRACT_RAW_BYTES: usize = 2 * 1024 * 1024;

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
    /// Explicitly opt into trusted `engram-lens ci-slice` (`ir.v1`) Stage-0 envelope mode.
    pub from_ci_slice: bool,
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

/// Extract structured `failure.v1` or `pr.v1` JSON from raw logs, diffs, or trusted `ci-slice` IR.
pub fn extract(
    client: &Client,
    schema: ExtractSchema,
    raw_input: &str,
    opts: &ExtractOptions,
) -> Result<ExtractResult, String> {
    let started = Instant::now();
    if raw_input.len() > MAX_EXTRACT_RAW_BYTES {
        return Err(format!(
            "extract input exceeds maximum size of {MAX_EXTRACT_RAW_BYTES} bytes"
        ));
    }
    if raw_input.trim().is_empty() {
        return Err("extract input cannot be empty".to_owned());
    }
    let raw_bytes = raw_input.len();
    let is_offline = client.is_offline() || opts.offline;

    let mut owned_window: Option<String> = None;
    let mut forbid_all_null: Option<String> = None;
    if opts.from_ci_slice {
        if schema != ExtractSchema::FailureV1 {
            return Err("--from-ci-slice is only supported with --schema failure.v1".to_owned());
        }
        match parse_trusted_ci_slice_envelope(raw_input)? {
            TrustedStage0Outcome::Resolved(parsed) => {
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
            TrustedStage0Outcome::UnresolvedWindow {
                window,
                forbid_all_null: guard,
            } => {
                owned_window = Some(window);
                forbid_all_null = guard;
            }
        }
    }
    let effective_text = owned_window.as_deref().unwrap_or(raw_input);

    // Zero-egress check strictly BEFORE resolving API keys, DNS, or opening sockets.
    let result = if is_offline {
        let data = run_offline_extractor(schema, effective_text)?;
        finish_result(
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
        )
    } else {
        execute_online_extract(client, schema, effective_text, opts, started, raw_bytes)?
    };

    if let Some(reason) = forbid_all_null
        && matches!(&result.data, ExtractedData::Failure(f) if f.is_all_null())
    {
        return Err(reason);
    }
    Ok(result)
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
    let deadline = started + Duration::from_millis(timeout_ms);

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
    match call_openrouter_extract(client, schema, &bounded, &primary_model, deadline) {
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
            let has_budget = !deadline.saturating_duration_since(Instant::now()).is_zero();
            if retryable
                && has_budget
                && let Some(fb_model) = fallback_model
            {
                match call_openrouter_extract(client, schema, &bounded, &fb_model, deadline) {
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
        ExtractSchema::FailureV1 => Ok(ExtractedData::Failure(extract_failure_v1_offline(text)?)),
        ExtractSchema::PrV1 => Ok(ExtractedData::Pr(extract_pr_v1_offline(text)?)),
    }
}

fn call_openrouter_extract(
    client: &Client,
    schema: ExtractSchema,
    text: &str,
    model: &str,
    deadline: Instant,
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

    match client
        .post_openrouter_chat_parsed(&body, deadline, |raw_bytes| {
            parse_chat_completion_strict(schema, model, raw_bytes)
        })
        .map_err(|(retryable, message)| CallFailure::Upstream { retryable, message })?
    {
        ChatHttpOutcome::Parsed(parsed) => Ok(parsed),
        ChatHttpOutcome::ParseError(err) => Err(CallFailure::SchemaInvalid(err)),
        ChatHttpOutcome::HttpError { status, message } => Err(CallFailure::Upstream {
            retryable: is_retryable_status(Some(status)),
            message,
        }),
    }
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

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
