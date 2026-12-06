//! Blocking HTTP Decisions API & OpenRouter ZDR Chat client.

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub(crate) use crate::client_http::is_retryable_status;
use crate::client_http::{
    build_provider_call, elapsed_millis, error_response, offline_response, post_json,
};
use crate::config::{Config, Provider};
use crate::egress::{
    DECIDE_CUSTOM_API_KEY_ENV, is_custom_gateway_url, validate_base_url_with_policy,
};
use crate::param_profiles::derive_chat_completions_url;
use crate::secret::{SecretString, load_api_key, redact_secrets};
use crate::types::{DecisionRequest, DecisionResponse, normalize_questions};
use crate::wire::{build_input_content, extract_error_message, parse_success};

/// OpenRouter Decisions API endpoint.
pub const OPENROUTER_URL: &str = "https://openrouter.ai/api/alpha/decisions";

/// Gemini Direct Decisions API endpoint.
pub const GEMINI_URL: &str = "https://generativelanguage.googleapis.com/v1beta/decisions";

/// Result of a failover-aware Decisions API call, preserving whether fallback succeeded.
#[derive(Debug, Clone)]
pub struct FailoverDecision {
    pub response: DecisionResponse,
    pub failover_used: bool,
}

/// Sanitized HTTP response from OpenRouter `/api/v1/chat/completions`.
pub(crate) struct ChatHttpResponse {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

struct AttemptOutcome {
    response: DecisionResponse,
    http_status: Option<u16>,
    transport_retryable: bool,
}

enum ExecuteErr {
    Http { status: u16, message: String },
    Transport { retryable: bool, message: String },
    Other(String),
}

/// Unified blocking Decisions API client supporting OpenRouter and Gemini Direct.
#[derive(Debug, Clone)]
pub struct Client {
    config: Config,
    agent: ureq::Agent,
    openrouter_url: String,
    gemini_url: String,
    allow_custom_endpoints: bool,
    api_key_overrides: HashMap<Provider, SecretString>,
    offline: bool,
    offline_reason: Option<String>,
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
        let allow_custom_endpoints = config.allow_custom_base_url;
        let offline = config.offline;
        let offline_reason = offline.then(|| "offline mode enabled (zero-egress)".to_owned());
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self {
            config,
            agent,
            openrouter_url,
            gemini_url: GEMINI_URL.to_owned(),
            allow_custom_endpoints,
            api_key_overrides: HashMap::new(),
            offline,
            offline_reason,
        })
    }

    /// Create a client by loading default or `DECIDE_CONFIG` configuration.
    pub fn from_default_config() -> Result<Self, String> {
        Self::new(Config::load(None)?)
    }

    /// Override provider base URLs (explicit opt-in for local loopback integration tests).
    pub fn with_endpoints(
        mut self,
        openrouter_url: impl Into<String>,
        gemini_url: impl Into<String>,
    ) -> Self {
        self.openrouter_url = openrouter_url.into();
        self.gemini_url = gemini_url.into();
        self.allow_custom_endpoints = true;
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
        let timeout_ms = req.timeout_ms.unwrap_or(self.config.timeout_ms);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        self.decide_attempt(req, Some(deadline)).response
    }

    /// Evaluate a `DecisionRequest` with automatic failover bounded by a single shared deadline.
    pub fn decide_with_failover_deadline(
        &self,
        req: &DecisionRequest,
        primary_model: &str,
        fallback_model: &str,
        deadline: Instant,
    ) -> FailoverDecision {
        let mut primary_req = req.clone();
        if primary_req.model.is_none() {
            primary_req.model = Some(primary_model.to_owned());
        }
        let primary = self.decide_attempt(&primary_req, Some(deadline));
        if primary.response.ok || primary.response.offline {
            return FailoverDecision {
                response: primary.response,
                failover_used: false,
            };
        }

        let retryable = is_retryable_status(primary.http_status) || primary.transport_retryable;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if req.model.is_some()
            || fallback_model.trim().is_empty()
            || primary.response.model == fallback_model
            || !retryable
            || remaining.is_zero()
        {
            return FailoverDecision {
                response: primary.response,
                failover_used: false,
            };
        }

        let mut fallback_req = req.clone();
        fallback_req.model = Some(fallback_model.to_owned());
        let mut fallback = self.decide_attempt(&fallback_req, Some(deadline));
        if fallback.response.ok {
            return FailoverDecision {
                response: fallback.response,
                failover_used: true,
            };
        }
        if let Some(primary_err) = &primary.response.error {
            let fb_err = fallback
                .response
                .error
                .as_deref()
                .unwrap_or("unknown error");
            fallback.response.error = Some(format!("{primary_err}; fallback failed: {fb_err}"));
        }
        FailoverDecision {
            response: fallback.response,
            failover_used: false,
        }
    }

    /// Evaluate a `DecisionRequest` with automatic failover from `primary_model` to `fallback_model`.
    pub fn decide_with_failover(
        &self,
        req: &DecisionRequest,
        primary_model: &str,
        fallback_model: &str,
    ) -> DecisionResponse {
        let timeout_ms = req.timeout_ms.unwrap_or(self.config.timeout_ms);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        self.decide_with_failover_deadline(req, primary_model, fallback_model, deadline)
            .response
    }

    /// Send a raw JSON body to OpenRouter `/api/v1/chat/completions` bounded by `deadline`.
    ///
    /// Enforces zero-egress offline mode *before* reading API keys, DNS, or opening sockets,
    /// validates the derived URL against the host/scheme policy, and scrubs the API key from
    /// both transport errors and non-2xx HTTP response bodies while the credential is in scope.
    pub(crate) fn post_openrouter_chat(
        &self,
        body: &[u8],
        deadline: Instant,
    ) -> Result<ChatHttpResponse, (bool, String)> {
        if self.offline {
            let reason = self
                .offline_reason
                .clone()
                .unwrap_or_else(|| "offline mode enabled (zero-egress)".to_owned());
            return Err((false, reason));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err((true, "request timed out: deadline exhausted".to_owned()));
        }
        let url = self.chat_completions_url();
        validate_base_url_with_policy(&url, self.allow_custom_endpoints)
            .map_err(|err| (false, err))?;
        let api_key = self
            .resolve_api_key_for_url(Provider::OpenRouter, &url)
            .map_err(|err| (false, err))?;
        let auth_val = format!("Bearer {}", api_key.expose());
        let (status, raw_bytes) = post_json(
            &self.agent,
            &url,
            ("Authorization", &auth_val),
            body,
            remaining,
        )
        .map_err(|(retryable, err)| (retryable, redact_secrets(&err, &[&api_key])))?;
        let sanitized = if (200..300).contains(&status) {
            raw_bytes
        } else {
            redact_secrets(&String::from_utf8_lossy(&raw_bytes), &[&api_key]).into_bytes()
        };
        Ok(ChatHttpResponse {
            status,
            body: sanitized,
        })
    }

    fn decide_attempt(&self, req: &DecisionRequest, deadline: Option<Instant>) -> AttemptOutcome {
        let started = Instant::now();
        let (provider, model) = self.resolve_route(req);
        if self.offline {
            let reason = self
                .offline_reason
                .clone()
                .unwrap_or_else(|| "offline mode enabled (zero-egress)".to_owned());
            return AttemptOutcome {
                response: offline_response(provider, model, elapsed_millis(started), reason),
                http_status: None,
                transport_retryable: false,
            };
        }
        let mut loaded_secrets: Vec<SecretString> = Vec::new();
        match self.execute(
            req,
            provider,
            &model,
            deadline,
            &mut loaded_secrets,
            started,
        ) {
            Ok(response) => AttemptOutcome {
                response,
                http_status: Some(200),
                transport_retryable: false,
            },
            Err(err) => {
                let elapsed_ms = elapsed_millis(started);
                let refs: Vec<&SecretString> = loaded_secrets.iter().collect();
                let (http_status, transport_retryable, raw_msg) = match err {
                    ExecuteErr::Http { status, message } => (Some(status), false, message),
                    ExecuteErr::Transport { retryable, message } => (None, retryable, message),
                    ExecuteErr::Other(message) => (None, false, message),
                };
                AttemptOutcome {
                    response: error_response(
                        provider,
                        model,
                        elapsed_ms,
                        redact_secrets(&raw_msg, &refs),
                    ),
                    http_status,
                    transport_retryable,
                }
            }
        }
    }

    fn execute(
        &self,
        req: &DecisionRequest,
        provider: Provider,
        model: &str,
        deadline: Option<Instant>,
        loaded_secrets: &mut Vec<SecretString>,
        started: Instant,
    ) -> Result<DecisionResponse, ExecuteErr> {
        let questions = normalize_questions(&req.questions).map_err(ExecuteErr::Other)?;
        let content = build_input_content(req).map_err(ExecuteErr::Other)?;
        let target_url = match provider {
            Provider::OpenRouter => self.openrouter_url.as_str(),
            Provider::Gemini => self.gemini_url.as_str(),
        };
        if provider == Provider::OpenRouter {
            validate_base_url_with_policy(target_url, self.allow_custom_endpoints)
                .map_err(ExecuteErr::Other)?;
        }
        let api_key = self
            .resolve_api_key_for_url(provider, target_url)
            .map_err(ExecuteErr::Other)?;
        loaded_secrets.push(api_key.clone());

        let timeout_ms = req.timeout_ms.unwrap_or(self.config.timeout_ms);
        if timeout_ms == 0 {
            return Err(ExecuteErr::Other("timeout_ms must be positive".to_owned()));
        }
        let timeout = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(ExecuteErr::Transport {
                        retryable: true,
                        message: "request timed out: deadline exhausted".to_owned(),
                    });
                }
                rem.min(Duration::from_millis(timeout_ms))
            }
            None => Duration::from_millis(timeout_ms),
        };

        let call = build_provider_call(
            provider,
            &self.openrouter_url,
            &self.gemini_url,
            model,
            &api_key,
            &content,
            &questions,
        )
        .map_err(ExecuteErr::Other)?;
        let (status, raw_bytes) = post_json(
            &self.agent,
            call.url,
            (call.auth_header_name, &call.auth_header_value),
            &call.body,
            timeout,
        )
        .map_err(|(retryable, message)| ExecuteErr::Transport { retryable, message })?;
        let elapsed_ms = elapsed_millis(started);

        if !(200..300).contains(&status) {
            return Err(ExecuteErr::Http {
                status,
                message: extract_error_message(status, &raw_bytes),
            });
        }
        parse_success(provider, model, elapsed_ms, &raw_bytes).map_err(ExecuteErr::Other)
    }

    fn resolve_api_key_for_url(
        &self,
        provider: Provider,
        url: &str,
    ) -> Result<SecretString, String> {
        if let Some(secret) = self.api_key_overrides.get(&provider)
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
        load_api_key(provider, &self.config.secrets_file)
    }
}
