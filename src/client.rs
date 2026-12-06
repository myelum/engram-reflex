//! Blocking HTTP Decisions API client for OpenRouter and Gemini Direct.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use crate::config::{Config, Provider};
use crate::param_profiles::derive_chat_completions_url;
use crate::secret::{SecretString, load_api_key, redact_secrets};
use crate::types::{DecisionRequest, DecisionResponse, Question, normalize_questions};
use crate::wire::{
    GeminiPayload, OpenRouterPayload, WireInput, build_input_content, extract_error_message,
    parse_success,
};

/// OpenRouter Decisions API endpoint.
pub const OPENROUTER_URL: &str = "https://openrouter.ai/api/alpha/decisions";

/// Gemini Direct Decisions API endpoint.
pub const GEMINI_URL: &str = "https://generativelanguage.googleapis.com/v1beta/decisions";

const USER_AGENT: &str = "decide-cli/1.0";

/// Unified blocking Decisions API client supporting OpenRouter and Gemini Direct.
#[derive(Debug, Clone)]
pub struct Client {
    config: Config,
    agent: ureq::Agent,
    openrouter_url: String,
    gemini_url: String,
    api_key_overrides: HashMap<Provider, SecretString>,
    offline: bool,
    offline_reason: Option<String>,
}

struct ProviderCall<'a> {
    url: &'a str,
    auth_header_name: &'static str,
    auth_header_value: String,
    body: Vec<u8>,
}

impl Client {
    /// Create a validated client from configuration.
    pub fn new(config: Config) -> Result<Self, String> {
        config.validate()?;
        let openrouter_url = config
            .base_url
            .as_deref()
            .map(str::trim)
            .unwrap_or(OPENROUTER_URL)
            .to_owned();
        let offline = config.offline;
        let offline_reason = if offline {
            Some("offline mode enabled (zero-egress)".to_owned())
        } else {
            None
        };
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self {
            config,
            agent,
            openrouter_url,
            gemini_url: GEMINI_URL.to_owned(),
            api_key_overrides: HashMap::new(),
            offline,
            offline_reason,
        })
    }

    /// Create a client by loading default or `DECIDE_CONFIG` configuration.
    pub fn from_default_config() -> Result<Self, String> {
        Self::new(Config::load(None)?)
    }

    /// Override provider base URLs (useful for local loopback integration tests).
    pub fn with_endpoints(
        mut self,
        openrouter_url: impl Into<String>,
        gemini_url: impl Into<String>,
    ) -> Self {
        self.openrouter_url = openrouter_url.into();
        self.gemini_url = gemini_url.into();
        self
    }

    /// Inject an explicit API key for a provider (takes precedence over env/file).
    pub fn with_api_key(mut self, provider: Provider, key: SecretString) -> Self {
        self.api_key_overrides.insert(provider, key);
        self
    }

    /// Enable or disable zero-egress offline mode on this client.
    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        if offline && self.offline_reason.is_none() {
            self.offline_reason = Some("offline mode enabled (zero-egress)".to_owned());
        } else if !offline {
            self.offline_reason = None;
        }
        self
    }

    /// Enable zero-egress offline mode with a specific human-readable reason.
    pub fn with_offline_reason(mut self, reason: impl Into<String>) -> Self {
        self.offline = true;
        self.offline_reason = Some(reason.into());
        self
    }

    /// Return `true` when zero-egress offline mode is enabled on this client.
    pub fn is_offline(&self) -> bool {
        self.offline
    }

    /// Return the human-readable reason offline mode was enabled, if active.
    pub fn offline_reason(&self) -> Option<&str> {
        self.offline_reason.as_deref()
    }

    /// Return the configured OpenRouter / OpenAI-compatible Decisions endpoint URL.
    pub fn openrouter_url(&self) -> &str {
        &self.openrouter_url
    }

    /// Return the derived OpenRouter `/api/v1/chat/completions` URL for ZDR extraction.
    pub fn chat_completions_url(&self) -> String {
        derive_chat_completions_url(&self.openrouter_url)
    }

    /// Return the configured Gemini Decisions endpoint URL.
    pub fn gemini_url(&self) -> &str {
        &self.gemini_url
    }

    /// Borrow the validated runtime configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Select `(provider, model)` using multimodal auto-routing and explicit overrides.
    pub fn resolve_route(&self, req: &DecisionRequest) -> (Provider, String) {
        let has_media = !req.media_paths.is_empty();
        let provider = req.provider.unwrap_or(if has_media {
            self.config.default_multimodal_provider
        } else {
            self.config.default_text_provider
        });
        if let Some(model) = &req.model {
            return (provider, model.clone());
        }
        if provider == self.config.default_multimodal_provider {
            return (provider, self.config.default_multimodal_model.clone());
        }
        (provider, self.config.default_text_model.clone())
    }

    /// Evaluate a `DecisionRequest` and return a normalized `DecisionResponse` (never panics).
    pub fn decide(&self, req: &DecisionRequest) -> DecisionResponse {
        let started = Instant::now();
        let (provider, model) = self.resolve_route(req);
        if self.offline {
            let reason = self
                .offline_reason
                .clone()
                .unwrap_or_else(|| "offline mode enabled (zero-egress)".to_owned());
            return offline_response(provider, model, elapsed_millis(started), reason);
        }
        let mut loaded_secrets: Vec<SecretString> = Vec::new();

        match self.execute(req, provider, &model, &mut loaded_secrets, started) {
            Ok(resp) => resp,
            Err(err) => {
                let elapsed_ms = elapsed_millis(started);
                let refs: Vec<&SecretString> = loaded_secrets.iter().collect();
                error_response(provider, model, elapsed_ms, redact_secrets(&err, &refs))
            }
        }
    }

    /// Evaluate a `DecisionRequest` with automatic failover from `primary_model` to
    /// `fallback_model` on HTTP 429, 5xx, timeout, or transport errors.
    ///
    /// Honors zero-egress offline mode immediately without opening any socket.
    pub fn decide_with_failover(
        &self,
        req: &DecisionRequest,
        primary_model: &str,
        fallback_model: &str,
    ) -> DecisionResponse {
        let mut primary_req = req.clone();
        if primary_req.model.is_none() {
            primary_req.model = Some(primary_model.to_owned());
        }
        let primary_resp = self.decide(&primary_req);
        if primary_resp.ok || primary_resp.offline {
            return primary_resp;
        }
        // Only fail over when the caller did not pin an explicit model override
        // and the fallback slug differs from the attempted primary model.
        if req.model.is_some()
            || fallback_model.trim().is_empty()
            || primary_resp.model == fallback_model
            || !is_failover_eligible_error(primary_resp.error.as_deref())
        {
            return primary_resp;
        }

        let mut fallback_req = req.clone();
        fallback_req.model = Some(fallback_model.to_owned());
        let mut fallback_resp = self.decide(&fallback_req);
        if fallback_resp.ok {
            return fallback_resp;
        }
        if let Some(primary_err) = &primary_resp.error {
            let fb_err = fallback_resp.error.as_deref().unwrap_or("unknown error");
            fallback_resp.error = Some(format!("{primary_err}; fallback failed: {fb_err}"));
        }
        fallback_resp
    }

    /// Send a raw JSON body to OpenRouter `/api/v1/chat/completions`.
    ///
    /// Enforces zero-egress offline mode *before* reading API keys, DNS, or opening sockets.
    pub(crate) fn post_openrouter_chat(
        &self,
        body: &[u8],
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>), String> {
        if self.offline {
            let reason = self
                .offline_reason
                .clone()
                .unwrap_or_else(|| "offline mode enabled (zero-egress)".to_owned());
            return Err(reason);
        }
        let api_key = self.resolve_api_key(Provider::OpenRouter)?;
        let url = self.chat_completions_url();
        let auth_val = format!("Bearer {}", api_key.expose());
        self.post_json(&url, ("Authorization", &auth_val), body, timeout)
            .map_err(|err| redact_secrets(&err, &[&api_key]))
    }

    fn execute(
        &self,
        req: &DecisionRequest,
        provider: Provider,
        model: &str,
        loaded_secrets: &mut Vec<SecretString>,
        started: Instant,
    ) -> Result<DecisionResponse, String> {
        let questions = normalize_questions(&req.questions)?;
        let content = build_input_content(req)?;
        let api_key = self.resolve_api_key(provider)?;
        loaded_secrets.push(api_key.clone());

        let timeout_ms = req.timeout_ms.unwrap_or(self.config.timeout_ms);
        if timeout_ms == 0 {
            return Err("timeout_ms must be positive".to_owned());
        }

        let call = self.build_provider_call(provider, model, &api_key, &content, &questions)?;
        let (status, raw_bytes) = self.post_json(
            call.url,
            (call.auth_header_name, &call.auth_header_value),
            &call.body,
            Duration::from_millis(timeout_ms),
        )?;
        let elapsed_ms = elapsed_millis(started);

        if !(200..300).contains(&status) {
            return Err(extract_error_message(status, &raw_bytes));
        }
        parse_success(provider, model, elapsed_ms, &raw_bytes)
    }

    fn resolve_api_key(&self, provider: Provider) -> Result<SecretString, String> {
        if let Some(secret) = self.api_key_overrides.get(&provider)
            && !secret.is_empty()
        {
            return Ok(secret.clone());
        }
        load_api_key(provider, &self.config.secrets_file)
    }

    fn build_provider_call<'a>(
        &'a self,
        provider: Provider,
        model: &str,
        api_key: &SecretString,
        content: &WireInput,
        questions: &BTreeMap<String, Question>,
    ) -> Result<ProviderCall<'a>, String> {
        match provider {
            Provider::OpenRouter => {
                let payload = OpenRouterPayload {
                    model,
                    state: content,
                    questions,
                };
                let body = serde_json::to_vec(&payload)
                    .map_err(|err| format!("failed to serialize OpenRouter request: {err}"))?;
                Ok(ProviderCall {
                    url: self.openrouter_url.as_str(),
                    auth_header_name: "Authorization",
                    auth_header_value: format!("Bearer {}", api_key.expose()),
                    body,
                })
            }
            Provider::Gemini => {
                let payload = GeminiPayload {
                    model,
                    input: content,
                    questions,
                };
                let body = serde_json::to_vec(&payload)
                    .map_err(|err| format!("failed to serialize Gemini request: {err}"))?;
                Ok(ProviderCall {
                    url: self.gemini_url.as_str(),
                    auth_header_name: "x-goog-api-key",
                    auth_header_value: api_key.expose().to_owned(),
                    body,
                })
            }
        }
    }

    fn post_json(
        &self,
        url: &str,
        auth_header: (&'static str, &str),
        body: &[u8],
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>), String> {
        let result = self
            .agent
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
}

fn is_failover_eligible_error(err: Option<&str>) -> bool {
    let Some(msg) = err else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("http 429")
        || lower.contains("http 500")
        || lower.contains("http 502")
        || lower.contains("http 503")
        || lower.contains("http 504")
        || lower.contains("timed out")
        || lower.contains("network error")
}

fn format_transport_error(err: ureq::Error) -> String {
    match err {
        ureq::Error::Timeout(kind) => format!("request timed out: {kind}"),
        ureq::Error::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            format!("request timed out: {io_err}")
        }
        other => format!("network error: {other}"),
    }
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn error_response(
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

fn offline_response(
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
