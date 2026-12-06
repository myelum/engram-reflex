//! Runtime configuration loading and validation for the Decisions API client.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::secret::{expand_tilde, expand_tilde_with_env, is_forbidden_secrets_path};

/// Default configuration file location.
pub const DEFAULT_CONFIG_PATH: &str = "~/.config/decide/config.json";

/// Default secrets file location.
pub const DEFAULT_SECRETS_FILE: &str = "~/.config/secrets/ai-keys.env";

/// Environment variable overriding the OpenRouter/OpenAI-compatible Decisions API endpoint URL.
pub const DECIDE_BASE_URL_ENV: &str = "DECIDE_BASE_URL";

/// Environment variable forcing zero-egress offline mode for all `decide` commands.
pub const DECIDE_OFFLINE_ENV: &str = "DECIDE_OFFLINE";

/// Environment variable forcing zero-egress offline mode (alias used by Engram hooks).
pub const ENGRAM_RERANK_OFFLINE_ENV: &str = "ENGRAM_RERANK_OFFLINE";

/// Relative per-repo sentinel path that automatically enforces zero-egress offline mode.
pub const NO_EGRESS_SENTINEL: &str = ".engram/no-egress";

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    pub offline: bool,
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
            base_url: None,
            offline: false,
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
        if let Some(url) = &self.base_url {
            validate_base_url(url)?;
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
    /// or `~/.config/decide/config.json`, applying environment overrides (`DECIDE_BASE_URL`,
    /// `DECIDE_OFFLINE`, `ENGRAM_RERANK_OFFLINE`).
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        Self::load_with_env(path, |name| std::env::var(name).ok())
    }

    /// Load and validate configuration using an injectable environment lookup (for tests).
    pub fn load_with_env<F>(path: Option<&Path>, env_lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let resolved = resolve_config_path_with_env(path, &env_lookup);
        let mut cfg = if !resolved.is_file() {
            Self::default()
        } else {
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
            serde_json::from_value(val)
                .map_err(|err| format!("invalid config {}: {err}", resolved.display()))?
        };

        if let Some(raw_url) = env_lookup(DECIDE_BASE_URL_ENV) {
            let trimmed = raw_url.trim();
            if !trimmed.is_empty() {
                cfg.base_url = Some(trimmed.to_owned());
            }
        }
        if offline_env_reason_with_env(&env_lookup).is_some() {
            cfg.offline = true;
        }

        cfg.validate()?;
        Ok(cfg)
    }
}

/// Validate a custom Decisions API gateway URL (`http://` or `https://` with non-empty host).
pub fn validate_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| format!("base_url must start with http:// or https://, got {trimmed:?}"))?;
    let host_part = rest.split('/').next().unwrap_or("");
    if host_part.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(format!("invalid base_url: {trimmed:?}"));
    }
    Ok(trimmed.to_owned())
}

/// Return `true` when an environment flag value represents an enabled boolean (`1`, `true`, `yes`, `on`).
pub fn is_truthy_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Return a human-readable reason if an offline environment variable is enabled.
pub fn offline_env_reason_with_env<F>(env_lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    for var in [DECIDE_OFFLINE_ENV, ENGRAM_RERANK_OFFLINE_ENV] {
        if let Some(val) = env_lookup(var)
            && is_truthy_flag(&val)
        {
            return Some(format!("offline mode enabled via {var}=1"));
        }
    }
    None
}

/// Return `true` if `DECIDE_OFFLINE` or `ENGRAM_RERANK_OFFLINE` is enabled in the environment.
pub fn is_offline_env() -> bool {
    offline_env_reason_with_env(|name| std::env::var(name).ok()).is_some()
}

/// Search `start_dir` and its ancestor directories (stopping at the enclosing `.git` root)
/// for a `.engram/no-egress` sentinel file/entry.
pub fn find_no_egress_sentinel(start_dir: &Path) -> Option<PathBuf> {
    let abs = if start_dir.is_absolute() {
        start_dir.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(start_dir)
    } else {
        start_dir.to_path_buf()
    };
    let resolved = fs::canonicalize(&abs).unwrap_or(abs);
    let search_root = if resolved.is_file() {
        resolved.parent().unwrap_or(resolved.as_path())
    } else {
        resolved.as_path()
    };

    for dir in search_root.ancestors() {
        let sentinel = dir.join(".engram").join("no-egress");
        if fs::symlink_metadata(&sentinel).is_ok() {
            return Some(sentinel);
        }
        if fs::symlink_metadata(dir.join(".git")).is_ok() {
            break;
        }
    }
    None
}

fn resolve_config_path_with_env<F>(explicit: Option<&Path>, env_lookup: F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(path) = explicit {
        return expand_tilde_with_env(&path.to_string_lossy(), &env_lookup);
    }
    if let Some(from_env) = env_lookup("DECIDE_CONFIG") {
        let trimmed = from_env.trim();
        if !trimmed.is_empty() {
            return expand_tilde_with_env(trimmed, &env_lookup);
        }
    }
    expand_tilde_with_env(DEFAULT_CONFIG_PATH, &env_lookup)
}
