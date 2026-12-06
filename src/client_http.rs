//! Low-level HTTP transport, wire request assembly, and error/offline response builders
//! shared by `Client`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::config::Provider;
use crate::secret::SecretString;
use crate::types::{DecisionResponse, Question};
use crate::wire::{GeminiPayload, OpenRouterPayload, WireInput};

const USER_AGENT: &str = "decide-cli/1.0";

pub(crate) struct ProviderCall<'a> {
    pub(crate) url: &'a str,
    pub(crate) auth_header_name: &'static str,
    pub(crate) auth_header_value: String,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn build_provider_call<'a>(
    provider: Provider,
    openrouter_url: &'a str,
    gemini_url: &'a str,
    model: &str,
    api_key: &SecretString,
    content: &WireInput,
    questions: &BTreeMap<String, Question>,
) -> Result<ProviderCall<'a>, String> {
    match provider {
        Provider::OpenRouter => {
            let body = serde_json::to_vec(&OpenRouterPayload {
                model,
                state: content,
                questions,
            })
            .map_err(|err| format!("failed to serialize OpenRouter request: {err}"))?;
            Ok(ProviderCall {
                url: openrouter_url,
                auth_header_name: "Authorization",
                auth_header_value: format!("Bearer {}", api_key.expose()),
                body,
            })
        }
        Provider::Gemini => {
            let body = serde_json::to_vec(&GeminiPayload {
                model,
                input: content,
                questions,
            })
            .map_err(|err| format!("failed to serialize Gemini request: {err}"))?;
            Ok(ProviderCall {
                url: gemini_url,
                auth_header_name: "x-goog-api-key",
                auth_header_value: api_key.expose().to_owned(),
                body,
            })
        }
    }
}

pub(crate) fn post_json(
    agent: &ureq::Agent,
    url: &str,
    auth_header: (&'static str, &str),
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), (bool, String)> {
    let result = agent
        .post(url)
        .config()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .build()
        .header("Content-Type", "application/json")
        .header("User-Agent", USER_AGENT)
        .header(auth_header.0, auth_header.1)
        .send(body);

    let mut resp = result.map_err(format_transport_error)?;
    let status = resp.status().as_u16();
    let bytes = resp
        .body_mut()
        .read_to_vec()
        .map_err(format_transport_error)?;
    Ok((status, bytes))
}

pub(crate) fn is_retryable_status(status: Option<u16>) -> bool {
    matches!(status, Some(429) | Some(500..=599))
}

pub(crate) fn format_transport_error(err: ureq::Error) -> (bool, String) {
    match err {
        ureq::Error::Timeout(kind) => (true, format!("request timed out: {kind}")),
        ureq::Error::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            (true, format!("request timed out: {io_err}"))
        }
        other => (true, format!("network error: {other}")),
    }
}

pub(crate) fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn error_response(
    provider: Provider,
    model: String,
    latency_ms: u64,
    error: String,
) -> DecisionResponse {
    DecisionResponse {
        ok: false,
        provider,
        model,
        latency_ms,
        cost_usd: None,
        input_tokens: None,
        answers: BTreeMap::new(),
        error: Some(error),
        offline: false,
    }
}

pub(crate) fn offline_response(
    provider: Provider,
    model: String,
    latency_ms: u64,
    error: String,
) -> DecisionResponse {
    DecisionResponse {
        ok: false,
        provider,
        model,
        latency_ms,
        cost_usd: None,
        input_tokens: None,
        answers: BTreeMap::new(),
        error: Some(error),
        offline: true,
    }
}
