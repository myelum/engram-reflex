//! Runtime configuration loading and validation for the Decisions API client.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::secret::{expand_tilde, is_forbidden_secrets_path};

/// Default configuration file location.
pub const DEFAULT_CONFIG_PATH: &str = "~/.config/decide/config.json";

/// Default secrets file location.
pub const DEFAULT_SECRETS_FILE: &str = "~/.config/secrets/ai-keys.env";

/// Supported Decisions API providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    OpenRouter,
    Gemini,
}

impl Provider {
    /// Wire name of the provider (`"openrouter"` or `"gemini"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenRouter => "openrouter",
            Self::Gemini => "gemini",
        }
    }

    /// Allowed environment variable name for this provider's API key.
    pub const fn env_var_name(self) -> &'static str {
        match self {
            Self::OpenRouter => "OPENROUTER_API_KEY",
            Self::Gemini => "GEMINI_API_KEY",
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Provider {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "openrouter" => Ok(Self::OpenRouter),
            "gemini" => Ok(Self::Gemini),
            other => Err(format!("unsupported provider: {other:?}")),
        }
    }
}

/// Validated runtime configuration for the Decisions client and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub default_text_provider: Provider,
    pub default_text_model: String,
    pub paid_text_model: String,
    pub long_context_model: String,
    pub default_multimodal_provider: Provider,
    pub default_multimodal_model: String,
    pub timeout_ms: u64,
    pub secrets_file: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_text_provider: Provider::OpenRouter,
            default_text_model: "perplexity/pplx-decider-v1.3:free".to_owned(),
            paid_text_model: "liquid/d1.3-ultra".to_owned(),
            long_context_model: "baseten/bison-1".to_owned(),
            default_multimodal_provider: Provider::Gemini,
            default_multimodal_model: "gemini-decision-1".to_owned(),
            timeout_ms: 5000,
            secrets_file: DEFAULT_SECRETS_FILE.to_owned(),
        }
    }
}

impl Config {
    /// Validate all configuration invariants at startup.
    pub fn validate(&self) -> Result<(), String> {
        if self.default_text_model.trim().is_empty() {
            return Err("empty default_text_model".to_owned());
        }
        if self.default_multimodal_model.trim().is_empty() {
            return Err("empty default_multimodal_model".to_owned());
        }
        if self.timeout_ms == 0 {
            return Err("timeout_ms must be a positive integer".to_owned());
        }
        let secrets_path = expand_tilde(&self.secrets_file);
        if is_forbidden_secrets_path(&secrets_path) {
            return Err(
                "config secrets_file must not point at anthropic.env (ANTHROPIC_API_KEY is forbidden)"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Load and validate configuration from an explicit path, `DECIDE_CONFIG`,
    /// or `~/.config/decide/config.json`, falling back to defaults if absent.
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let resolved = resolve_config_path(path);
        if !resolved.is_file() {
            let cfg = Self::default();
            cfg.validate()?;
            return Ok(cfg);
        }
        let raw = fs::read_to_string(&resolved)
            .map_err(|err| format!("failed to load config {}: {err}", resolved.display()))?;
        let val: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|err| format!("failed to load config {}: {err}", resolved.display()))?;
        if !val.is_object() {
            return Err(format!(
                "config {} must be a JSON object",
                resolved.display()
            ));
        }
        let cfg: Self = serde_json::from_value(val)
            .map_err(|err| format!("invalid config {}: {err}", resolved.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }
}

fn resolve_config_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return expand_tilde(&path.to_string_lossy());
    }
    if let Ok(from_env) = std::env::var("DECIDE_CONFIG") {
        let trimmed = from_env.trim();
        if !trimmed.is_empty() {
            return expand_tilde(trimmed);
        }
    }
    expand_tilde(DEFAULT_CONFIG_PATH)
}
