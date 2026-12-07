//! Secret handling, redaction, and safe API key resolution.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::Provider;

/// Allowed secret key names when reading an env file.
const ALLOWED_SECRET_KEYS: [&str; 2] = ["OPENROUTER_API_KEY", "GEMINI_API_KEY"];

/// Opaque wrapper around a secret string whose `Debug` and `Display`
/// implementations always emit `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a raw secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose the raw secret string strictly at API authorization boundaries.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns true if the underlying secret string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

fn resolve_home_dir<F>(env_lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    for var in ["HOME", "USERPROFILE"] {
        if let Some(val) = env_lookup(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Expand a leading `~`, `~/`, or `~\` using an injectable environment lookup
/// (`HOME` first, falling back to Windows `USERPROFILE`).
pub fn expand_tilde_with_env<F>(raw: &str, env_lookup: F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    if raw == "~"
        && let Some(home) = resolve_home_dir(&env_lookup)
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = resolve_home_dir(&env_lookup)
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// Expand a leading `~`, `~/`, or `~\` using `HOME` (falling back to Windows `USERPROFILE`).
pub fn expand_tilde(raw: &str) -> PathBuf {
    expand_tilde_with_env(raw, |name| std::env::var(name).ok())
}

/// Losslessly expand a leading `~`, `~/`, or `~\` on a `&Path`, preserving non-UTF-8
/// `OsStr` paths untouched without `.to_string_lossy()` mangling (P1-1).
pub fn expand_tilde_path(path: &Path) -> PathBuf {
    if let Some(s) = path.to_str()
        && (s == "~" || s.starts_with("~/") || s.starts_with("~\\"))
    {
        return expand_tilde(s);
    }
    path.to_path_buf()
}

/// Returns true if the given path points at a forbidden `anthropic.env` file.
pub fn is_forbidden_secrets_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("anthropic.env"))
}

/// Scrub any loaded non-empty secret values from an error or diagnostic message.
pub fn redact_secrets(text: &str, secrets: &[&SecretString]) -> String {
    let mut cleaned = text.to_owned();
    for secret in secrets {
        let raw = secret.expose();
        if !raw.is_empty() {
            cleaned = cleaned.replace(raw, "[REDACTED]");
        }
    }
    cleaned
}

/// Replace occurrences of the current user's `$HOME` / `USERPROFILE` directory prefix
/// (and its canonicalized path, if distinct) with `~` so local user paths never leak
/// in error messages or JSON diagnostics.
pub fn scrub_home_paths(text: &str) -> String {
    let mut prefixes = collect_home_prefixes(|name| std::env::var(name).ok());
    let mut canonical = Vec::new();
    for prefix in &prefixes {
        if let Ok(resolved) = fs::canonicalize(prefix)
            && let Some(s) = resolved.to_str()
        {
            let trimmed = s.trim_end_matches(['/', '\\']);
            if trimmed.len() > 1
                && !prefixes.iter().any(|p| p == trimmed)
                && !canonical.iter().any(|p| p == trimmed)
            {
                canonical.push(trimmed.to_owned());
            }
        }
    }
    prefixes.extend(canonical);
    scrub_prefixes(text, &mut prefixes)
}

/// Injectable variant of `scrub_home_paths` for deterministic unit testing.
pub fn scrub_home_paths_with_env<F>(text: &str, env_lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut prefixes = collect_home_prefixes(env_lookup);
    scrub_prefixes(text, &mut prefixes)
}

fn collect_home_prefixes<F>(env_lookup: F) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut prefixes = Vec::new();
    for var in ["HOME", "USERPROFILE"] {
        if let Some(raw) = env_lookup(var) {
            let trimmed = raw.trim().trim_end_matches(['/', '\\']);
            if trimmed.len() > 1 && !prefixes.iter().any(|p| p == trimmed) {
                prefixes.push(trimmed.to_owned());
            }
        }
    }
    prefixes
}

fn scrub_prefixes(text: &str, prefixes: &mut [String]) -> String {
    if prefixes.is_empty() {
        return text.to_owned();
    }
    prefixes.sort_by_key(|a| std::cmp::Reverse(a.len()));
    let mut cleaned = text.to_owned();
    for prefix in prefixes.iter() {
        cleaned = replace_path_prefix(&cleaned, prefix);
    }
    cleaned
}

fn replace_path_prefix(text: &str, prefix: &str) -> String {
    if prefix.is_empty() || !text.contains(prefix) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + prefix.len()..];
        let at_boundary = after.chars().next().is_none_or(|c| {
            matches!(
                c,
                '/' | '\\'
                    | ':'
                    | ' '
                    | '\t'
                    | '\n'
                    | '\r'
                    | '"'
                    | '\''
                    | ','
                    | ';'
                    | ')'
                    | ']'
                    | '}'
            )
        });
        if at_boundary {
            out.push('~');
        } else {
            out.push_str(prefix);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Read ONLY allowed API key entries (`OPENROUTER_API_KEY`, `GEMINI_API_KEY`)
/// from the configured env file. Explicitly refuses `anthropic.env`.
pub fn parse_env_file(path: &Path) -> Result<HashMap<String, SecretString>, String> {
    if is_forbidden_secrets_path(path) {
        return Err(
            "refusing to read anthropic.env: ANTHROPIC_API_KEY and anthropic.env are forbidden"
                .to_owned(),
        );
    }
    if !path.is_file() {
        return Ok(HashMap::new());
    }
    let content = fs::read_to_string(path).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to read secrets file {}: {err}",
            path.display()
        ))
    })?;
    let mut found = HashMap::new();
    for raw_line in content.lines() {
        let Some((key, val)) = parse_env_line(raw_line) else {
            continue;
        };
        if ALLOWED_SECRET_KEYS.contains(&key) && !val.is_empty() {
            found.insert(key.to_owned(), SecretString::new(val));
        }
    }
    Ok(found)
}

fn parse_env_line(raw_line: &str) -> Option<(&str, &str)> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let line = trimmed
        .strip_prefix("export ")
        .map(str::trim)
        .unwrap_or(trimmed);
    let (raw_key, raw_val) = line.split_once('=')?;
    let key = raw_key.trim();
    let val = strip_matching_quotes(raw_val.trim());
    Some((key, val))
}

fn strip_matching_quotes(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

/// Resolve the API key for `provider` from the environment first, then `secrets_file`.
pub fn load_api_key(provider: Provider, secrets_file: &str) -> Result<SecretString, String> {
    load_api_key_with_env(provider, secrets_file, |name| std::env::var(name).ok())
}

/// Resolve the API key using an injectable environment lookup (for deterministic testing).
pub fn load_api_key_with_env<F>(
    provider: Provider,
    secrets_file: &str,
    env_lookup: F,
) -> Result<SecretString, String>
where
    F: Fn(&str) -> Option<String>,
{
    let path = expand_tilde_with_env(secrets_file, &env_lookup);
    if is_forbidden_secrets_path(&path) {
        return Err(
            "refusing to read anthropic.env: ANTHROPIC_API_KEY and anthropic.env are forbidden"
                .to_owned(),
        );
    }
    let env_var = provider.env_var_name();
    if let Some(raw) = env_lookup(env_var) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(SecretString::new(trimmed));
        }
    }
    let parsed = parse_env_file(&path)?;
    if let Some(secret) = parsed.get(env_var)
        && !secret.is_empty()
    {
        return Ok(secret.clone());
    }
    Err(format!("missing API key for {provider} ({env_var})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_home_and_userprofile_without_mangling_siblings() {
        let env = |name: &str| match name {
            "HOME" => Some("/var/tmp/sandbox-user/".to_owned()),
            "USERPROFILE" => Some(r"D:\profiles\sandbox-user\".to_owned()),
            _ => None,
        };
        assert_eq!(
            scrub_home_paths_with_env("file not found: /var/tmp/sandbox-user/shots/ui.png", env),
            "file not found: ~/shots/ui.png"
        );
        assert_eq!(
            scrub_home_paths_with_env(
                r"failed to read D:\profiles\sandbox-user\secrets.env: denied",
                env
            ),
            r"failed to read ~\secrets.env: denied"
        );
        assert_eq!(
            scrub_home_paths_with_env("other user: /var/tmp/sandbox-user2/shots/ui.png", env),
            "other user: /var/tmp/sandbox-user2/shots/ui.png"
        );
        assert_eq!(
            scrub_home_paths_with_env("root path /tmp/x", |_| Some("/".to_owned())),
            "root path /tmp/x"
        );
    }
}
