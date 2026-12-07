//! Low-level HTTP transport (redirects disabled), credential resolution, wire request
//! assembly, and error/offline response builders shared by `Client`.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use crate::config::Provider;
use crate::egress::{DECIDE_CUSTOM_API_KEY_ENV, is_custom_gateway_url};
use crate::secret::{SecretString, load_api_key, redact_secrets};
use crate::types::{DecisionResponse, Question};
use crate::wire::{
    GeminiPayload, OpenRouterPayload, WireInput, format_http_error_diagnostic, parse_success,
};

const USER_AGENT: &str = "decide-cli/1.0";

/// Outcome of a single Decisions API dispatch attempt with exact transport dial tracking.
pub(crate) struct AttemptOutcome {
    pub(crate) response: DecisionResponse,
    pub(crate) http_status: Option<u16>,
    pub(crate) transport_retryable: bool,
    pub(crate) dialed: bool,
}

/// Internal error classification distinguishing pre-dial errors from post-dial HTTP/transport errors.
pub(crate) enum ExecuteErr {
    Http {
        status: u16,
        message: String,
    },
    Transport {
        retryable: bool,
        dialed: bool,
        message: String,
    },
    Other {
        dialed: bool,
        message: String,
    },
}

/// Build a zero-dial offline `AttemptOutcome`.
pub(crate) fn offline_attempt(
    provider: Provider,
    model: String,
    started: Instant,
    reason: String,
) -> AttemptOutcome {
    AttemptOutcome {
        response: offline_response(provider, model, elapsed_millis(started), reason),
        http_status: None,
        transport_retryable: false,
        dialed: false,
    }
}

/// Convert an `ExecuteErr` into a secret-redacted `AttemptOutcome` preserving dial status.
pub(crate) fn error_attempt(
    provider: Provider,
    model: String,
    started: Instant,
    err: ExecuteErr,
    loaded_secrets: &[SecretString],
) -> AttemptOutcome {
    let elapsed_ms = elapsed_millis(started);
    let refs: Vec<&SecretString> = loaded_secrets.iter().collect();
    let (http_status, transport_retryable, dialed, raw_msg) = match err {
        ExecuteErr::Http { status, message } => (Some(status), false, true, message),
        ExecuteErr::Transport {
            retryable,
            dialed,
            message,
        } => (None, retryable, dialed, message),
        ExecuteErr::Other { dialed, message } => (None, false, dialed, message),
    };
    AttemptOutcome {
        response: error_response(provider, model, elapsed_ms, redact_secrets(&raw_msg, &refs)),
        http_status,
        transport_retryable,
        dialed,
    }
}

/// Outcome of an OpenRouter `/api/v1/chat/completions` HTTP call with parsed payload.
///
/// Both non-2xx error messages AND HTTP-200 parse/schema errors are scrubbed against the
/// loaded secret while it is still in scope (P1-2).
pub(crate) enum ChatHttpOutcome<T> {
    Parsed(T),
    ParseError(String),
    HttpError { status: u16, message: String },
}

pub(crate) struct ProviderCall<'a> {
    pub(crate) url: &'a str,
    pub(crate) auth_header_name: &'static str,
    pub(crate) auth_header_value: String,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn resolve_api_key_for_url(
    overrides: &HashMap<Provider, SecretString>,
    secrets_file: &str,
    provider: Provider,
    url: &str,
) -> Result<SecretString, String> {
    if let Some(secret) = overrides.get(&provider)
        && !secret.is_empty()
    {
        return Ok(secret.clone());
    }
    if provider == Provider::OpenRouter && is_custom_gateway_url(url) {
        if let Ok(raw) = std::env::var(DECIDE_CUSTOM_API_KEY_ENV) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(SecretString::new(trimmed));
            }
        }
        return Err(format!(
            "missing custom gateway API key ({DECIDE_CUSTOM_API_KEY_ENV}): \
             refusing to send OPENROUTER_API_KEY to non-OpenRouter base_url"
        ));
    }
    load_api_key(provider, secrets_file)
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

/// POST JSON with automatic redirects disabled (`max_redirects(0)`) so 301/302/303 responses
/// can never escape host/scheme validation or leak credentials (`Authorization`/`x-goog-api-key`).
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
        .max_redirects(0)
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

/// Dispatch a prepared `ProviderCall` bounded by `deadline`, distinguishing pre-dial
/// deadline expiration (`dialed: false`) from post-dial HTTP/transport/parse outcomes.
pub(crate) fn send_decision_call(
    agent: &ureq::Agent,
    call: &ProviderCall<'_>,
    provider: Provider,
    model: &str,
    deadline: Option<Instant>,
    timeout_ms: u64,
    started: Instant,
) -> Result<DecisionResponse, ExecuteErr> {
    let timeout =
        remaining_before_deadline(deadline, timeout_ms).map_err(|(retryable, message)| {
            ExecuteErr::Transport {
                retryable,
                dialed: false,
                message,
            }
        })?;
    let (status, raw_bytes) = post_json(
        agent,
        call.url,
        (call.auth_header_name, &call.auth_header_value),
        &call.body,
        timeout,
    )
    .map_err(|(retryable, message)| ExecuteErr::Transport {
        retryable,
        dialed: true,
        message,
    })?;
    let elapsed_ms = elapsed_millis(started);
    if !(200..300).contains(&status) {
        return Err(ExecuteErr::Http {
            status,
            message: format_http_error_diagnostic(status),
        });
    }
    parse_success(provider, model, elapsed_ms, &raw_bytes).map_err(|message| ExecuteErr::Other {
        dialed: true,
        message,
    })
}

/// Compute remaining time before `deadline` capped by `timeout_ms`, returning a retryable
/// timeout error if the deadline is already exhausted.
pub(crate) fn remaining_before_deadline(
    deadline: Option<Instant>,
    timeout_ms: u64,
) -> Result<Duration, (bool, String)> {
    match deadline {
        Some(dl) => {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err((true, "request timed out: deadline exhausted".to_owned()));
            }
            Ok(rem.min(Duration::from_millis(timeout_ms)))
        }
        None => Ok(Duration::from_millis(timeout_ms)),
    }
}

/// Execute an OpenRouter `/api/v1/chat/completions` POST, recomputing remaining deadline
/// immediately before transport and decoding+redacting ALL error messages (both non-2xx
/// HTTP errors and HTTP-200 parse/schema errors) while `api_key` is still in scope.
pub(crate) fn send_openrouter_chat_parsed<T, F>(
    agent: &ureq::Agent,
    url: &str,
    api_key: &SecretString,
    body: &[u8],
    deadline: Instant,
    parser: F,
) -> Result<ChatHttpOutcome<T>, (bool, String)>
where
    F: FnOnce(&[u8]) -> Result<T, String>,
{
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((true, "request timed out: deadline exhausted".to_owned()));
    }
    let auth_val = format!("Bearer {}", api_key.expose());
    let (status, raw_bytes) = post_json(agent, url, ("Authorization", &auth_val), body, remaining)
        .map_err(|(retryable, err)| (retryable, redact_secrets(&err, &[api_key])))?;

    if (200..300).contains(&status) {
        return match parser(&raw_bytes) {
            Ok(parsed) => Ok(ChatHttpOutcome::Parsed(parsed)),
            Err(parse_err) => Ok(ChatHttpOutcome::ParseError(redact_secrets(
                &parse_err,
                &[api_key],
            ))),
        };
    }
    // Never echo provider response body bytes or decoded text in error diagnostics (P1-2).
    let safe_msg = format_http_error_diagnostic(status);
    Ok(ChatHttpOutcome::HttpError {
        status,
        message: safe_msg,
    })
}

pub(crate) fn is_retryable_status(status: Option<u16>) -> bool {
    matches!(status, Some(429) | Some(500..=599))
}

pub(crate) fn format_transport_error(err: ureq::Error) -> (bool, String) {
    match err {
        ureq::Error::Timeout(_) => (true, "request timed out".to_owned()),
        ureq::Error::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            (true, "request timed out".to_owned())
        }
        ureq::Error::Io(io_err) => (true, format!("network I/O error ({:?})", io_err.kind())),
        _ => (true, "network transport error".to_owned()),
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
