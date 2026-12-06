//! Blocking HTTP Decisions API & OpenRouter ZDR Chat client.

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub(crate) use crate::client_http::{ChatHttpOutcome, is_retryable_status};
use crate::client_http::{
    build_provider_call, elapsed_millis, error_response, offline_response, post_json,
    remaining_before_deadline, resolve_api_key_for_url, send_openrouter_chat_parsed,
};
use crate::config::{Config, Provider, offline_env_reason_with_env};
use crate::egress::{check_no_egress_sentinel, validate_base_url_with_policy};
use crate::param_profiles::derive_chat_completions_url;
use crate::secret::{SecretString, expand_tilde_path, redact_secrets};
use crate::types::{DecisionRequest, DecisionResponse, normalize_questions};
use crate::wire::{build_input_content, extract_error_message_redacted, parse_success};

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
    /// Create a validated client from configuration (automatic redirects disabled).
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
            .max_redirects(0)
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

    /// Enable or disable explicit offline mode on this client.
    ///
    /// Note: `with_offline(false)` never overrides an active `DECIDE_OFFLINE` /
    /// `ENGRAM_RERANK_OFFLINE` environment flag or `.engram/no-egress` sentinel (P1-1).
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

    /// Compute the effective zero-egress offline reason at dispatch time, enforcing
    /// explicit client offline state, `DECIDE_OFFLINE`/`ENGRAM_RERANK_OFFLINE` env vars,
    /// and the CWD `.engram/no-egress` sentinel (cannot be cleared by `with_offline(false)`).
    pub fn effective_offline_reason(&self) -> Option<String> {
        let cwd = std::env::current_dir();
        self.effective_offline_reason_with(|name| std::env::var(name).ok(), cwd.as_deref().ok())
    }

    /// Injectable variant of `effective_offline_reason` for deterministic library-boundary testing.
    pub fn effective_offline_reason_with<F>(
        &self,
        env_lookup: F,
        cwd: Option<&std::path::Path>,
    ) -> Option<String>
    where
        F: Fn(&str) -> Option<String>,
    {
        if self.offline {
            return Some(
                self.offline_reason
                    .clone()
                    .unwrap_or_else(|| "offline mode enabled (zero-egress)".to_owned()),
            );
        }
        if let Some(reason) = offline_env_reason_with_env(env_lookup) {
            return Some(reason);
        }
        match cwd {
            Some(dir) => check_no_egress_sentinel(dir).offline_reason(),
            None => Some("offline mode (fail-closed): failed to read current_dir".to_owned()),
        }
    }

    /// Return `true` when zero-egress offline mode is active (client flag, env var, or sentinel).
    pub fn is_offline(&self) -> bool {
        self.effective_offline_reason().is_some()
    }

    /// Return the explicit offline reason configured on this client, if any.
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

    /// Send a raw JSON body to OpenRouter `/api/v1/chat/completions` bounded by `deadline`,
    /// running `parser` while the loaded credential is still in scope so even HTTP-200
    /// schema/parse errors are scrubbed before returning to the caller.
    pub(crate) fn post_openrouter_chat_parsed<T, F>(
        &self,
        body: &[u8],
        deadline: Instant,
        parser: F,
    ) -> Result<ChatHttpOutcome<T>, (bool, String)>
    where
        F: FnOnce(&[u8]) -> Result<T, String>,
    {
        if let Some(reason) = self.effective_offline_reason() {
            return Err((false, reason));
        }
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Err((true, "request timed out: deadline exhausted".to_owned()));
        }
        let url = self.chat_completions_url();
        validate_base_url_with_policy(&url, self.allow_custom_endpoints)
            .map_err(|err| (false, err))?;
        let api_key = resolve_api_key_for_url(
            &self.api_key_overrides,
            &self.config.secrets_file,
            Provider::OpenRouter,
            &url,
        )
        .map_err(|err| (false, err))?;
        send_openrouter_chat_parsed(&self.agent, &url, &api_key, body, deadline, parser)
    }

    fn decide_attempt(&self, req: &DecisionRequest, deadline: Option<Instant>) -> AttemptOutcome {
        let started = Instant::now();
        let (provider, model) = self.resolve_route(req);
        if let Some(reason) = self.effective_offline_reason() {
            return AttemptOutcome {
                response: offline_response(provider, model, elapsed_millis(started), reason),
                http_status: None,
                transport_retryable: false,
            };
        }
        for media_path in &req.media_paths {
            let expanded = expand_tilde_path(media_path);
            if let Some(reason) = check_no_egress_sentinel(&expanded).offline_reason() {
                return AttemptOutcome {
                    response: offline_response(provider, model, elapsed_millis(started), reason),
                    http_status: None,
                    transport_retryable: false,
                };
            }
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
        let api_key = resolve_api_key_for_url(
            &self.api_key_overrides,
            &self.config.secrets_file,
            provider,
            target_url,
        )
        .map_err(ExecuteErr::Other)?;
        loaded_secrets.push(api_key.clone());

        let timeout_ms = req.timeout_ms.unwrap_or(self.config.timeout_ms);
        if timeout_ms == 0 {
            return Err(ExecuteErr::Other("timeout_ms must be positive".to_owned()));
        }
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

        // Recompute remaining budget immediately before transport (after local prep & key load).
        let timeout = remaining_before_deadline(deadline, timeout_ms)
            .map_err(|(retryable, message)| ExecuteErr::Transport { retryable, message })?;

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
                message: extract_error_message_redacted(status, &raw_bytes, &[&api_key]),
            });
        }
        parse_success(provider, model, elapsed_ms, &raw_bytes).map_err(ExecuteErr::Other)
    }
}
