//! Zero-egress sentinel enforcement (lexical + canonical ancestry, fail-closed on FS errors)
//! and structural `DECIDE_BASE_URL` host/scheme validation.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// Environment variable opting into a custom Decisions/Chat gateway URL (`DECIDE_BASE_URL`).
pub const DECIDE_ALLOW_CUSTOM_BASE_URL_ENV: &str = "DECIDE_ALLOW_CUSTOM_BASE_URL";

/// Separately scoped API key env var used when routing to a custom (non-OpenRouter) gateway.
pub const DECIDE_CUSTOM_API_KEY_ENV: &str = "DECIDE_CUSTOM_API_KEY";

/// Trusted default OpenRouter hosts allowed without custom-gateway opt-in.
const TRUSTED_OPENROUTER_HOSTS: [&str; 2] = ["openrouter.ai", "api.openrouter.ai"];

/// Result of checking a path's lexical and canonical ancestry for `.engram/no-egress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentinelCheck {
    /// A `.engram/no-egress` sentinel was found at the given path.
    Found(PathBuf),
    /// Filesystem metadata or canonicalization failed with an indeterminate error (fail closed!).
    Indeterminate { path: PathBuf, reason: String },
    /// Both lexical and canonical ancestry up to `.git` root were verified clear.
    Clear,
}

impl SentinelCheck {
    /// Return a human-readable offline reason if this check enforces zero-egress.
    pub fn offline_reason(&self) -> Option<String> {
        match self {
            Self::Found(path) => Some(format!(
                "offline mode: zero-egress sentinel found at {}",
                path.display()
            )),
            Self::Indeterminate { path, reason } => Some(format!(
                "offline mode (fail-closed): cannot verify zero-egress boundary at {}: {reason}",
                path.display()
            )),
            Self::Clear => None,
        }
    }

    /// Return the sentinel/error path if zero-egress is triggered.
    pub fn triggered_path(&self) -> Option<PathBuf> {
        match self {
            Self::Found(path) | Self::Indeterminate { path, .. } => Some(path.clone()),
            Self::Clear => None,
        }
    }
}

/// Check BOTH lexical ancestry and resolved/canonicalized ancestry of `start_path`
/// (including nonexistent target paths via their existing parent ancestors) for
/// `.engram/no-egress`, stopping at each `.git` root and failing closed on I/O errors.
pub fn check_no_egress_sentinel(start_path: &Path) -> SentinelCheck {
    let abs = if start_path.is_absolute() {
        normalize_lexical(start_path)
    } else {
        match std::env::current_dir() {
            Ok(cwd) => normalize_lexical(&cwd.join(start_path)),
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: start_path.to_path_buf(),
                    reason: format!("failed to read current_dir: {err}"),
                };
            }
        }
    };

    match walk_ancestors_for_sentinel(&abs) {
        SentinelCheck::Clear => {}
        triggered => return triggered,
    }

    // Also inspect canonicalized ancestry of the deepest existing ancestor so symlinks
    // pointing into or out of a protected repo can never bypass `.engram/no-egress`.
    for cand in abs.ancestors() {
        match fs::symlink_metadata(cand) {
            Ok(meta) => {
                match fs::canonicalize(cand) {
                    Ok(canon) => {
                        if canon != cand {
                            let res = walk_ancestors_for_sentinel(&canon);
                            if res != SentinelCheck::Clear {
                                return res;
                            }
                        }
                    }
                    Err(err) if is_absent_error(&err) => {
                        // Dangling symlink: also check the raw link target lexically.
                        if meta.file_type().is_symlink()
                            && let Ok(target) = fs::read_link(cand)
                        {
                            let resolved_target = if target.is_absolute() {
                                normalize_lexical(&target)
                            } else {
                                normalize_lexical(&cand.parent().unwrap_or(cand).join(target))
                            };
                            let res = walk_ancestors_for_sentinel(&resolved_target);
                            if res != SentinelCheck::Clear {
                                return res;
                            }
                        }
                    }
                    Err(err) => {
                        return SentinelCheck::Indeterminate {
                            path: cand.to_path_buf(),
                            reason: err.to_string(),
                        };
                    }
                }
                break;
            }
            Err(err) if is_absent_error(&err) => continue,
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: cand.to_path_buf(),
                    reason: err.to_string(),
                };
            }
        }
    }

    SentinelCheck::Clear
}

/// Backward-compatible wrapper returning `Some(path)` when a sentinel is found OR
/// when an indeterminate filesystem error forces fail-closed zero-egress.
pub fn find_no_egress_sentinel(start_dir: &Path) -> Option<PathBuf> {
    check_no_egress_sentinel(start_dir).triggered_path()
}

fn walk_ancestors_for_sentinel(start: &Path) -> SentinelCheck {
    for dir in start.ancestors() {
        let sentinel = dir.join(".engram").join("no-egress");
        match fs::symlink_metadata(&sentinel) {
            Ok(_) => return SentinelCheck::Found(sentinel),
            Err(err) if is_absent_error(&err) => {}
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: sentinel,
                    reason: err.to_string(),
                };
            }
        }

        let git_marker = dir.join(".git");
        match fs::symlink_metadata(&git_marker) {
            Ok(_) => break,
            Err(err) if is_absent_error(&err) => {}
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: git_marker,
                    reason: err.to_string(),
                };
            }
        }
    }
    SentinelCheck::Clear
}

fn is_absent_error(err: &std::io::Error) -> bool {
    matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Parsed structural components of an HTTP(S) URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub normalized: String,
}

impl ParsedUrl {
    /// Returns `true` if `host` is an official OpenRouter host (`openrouter.ai` / `api.openrouter.ai`).
    pub fn is_trusted_openrouter(&self) -> bool {
        self.scheme == "https" && is_trusted_openrouter_host(&self.host)
    }

    /// Returns `true` if `host` is a local loopback address (`127.0.0.1`, `localhost`, `[::1]`).
    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.host)
    }
}

/// Structurally parse an `http://` or `https://` URL without external dependencies.
pub fn parse_http_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '#')
    {
        return Err(format!("invalid base_url: {trimmed:?}"));
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(format!(
            "base_url must start with https:// or http://, got {trimmed:?}"
        ));
    };

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "invalid base_url authority (empty or contains userinfo): {trimmed:?}"
        ));
    }

    let (host, port) = parse_host_port(authority, trimmed)?;
    Ok(ParsedUrl {
        scheme: scheme.to_owned(),
        host: host.to_ascii_lowercase(),
        port,
        normalized: trimmed.to_owned(),
    })
}

fn parse_host_port<'a>(
    authority: &'a str,
    full_url: &str,
) -> Result<(&'a str, Option<u16>), String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!("unclosed IPv6 host in base_url: {full_url:?}"));
        };
        let host = &authority[..=close_idx + 1];
        let tail = &after_open[close_idx + 1..];
        let port = parse_optional_port(tail, full_url)?;
        if host.len() <= 2 {
            return Err(format!("empty IPv6 host in base_url: {full_url:?}"));
        }
        return Ok((host, port));
    }

    let (host, port_tail) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(format!("invalid host in base_url: {full_url:?}"));
    }
    let port = match port_tail {
        Some(p) => Some(parse_port_str(p, full_url)?),
        None => None,
    };
    Ok((host, port))
}

fn parse_optional_port(tail: &str, full_url: &str) -> Result<Option<u16>, String> {
    if tail.is_empty() {
        return Ok(None);
    }
    let Some(port_str) = tail.strip_prefix(':') else {
        return Err(format!(
            "unexpected characters after IPv6 host: {full_url:?}"
        ));
    };
    Ok(Some(parse_port_str(port_str, full_url)?))
}

fn parse_port_str(port_str: &str, full_url: &str) -> Result<u16, String> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in base_url: {full_url:?}"))?;
    if port == 0 {
        return Err(format!("port 0 is not valid in base_url: {full_url:?}"));
    }
    Ok(port)
}

/// Validate a base URL using the default strict policy (HTTPS + trusted OpenRouter host only).
pub fn validate_base_url(raw: &str) -> Result<String, String> {
    validate_base_url_with_policy(raw, false)
}

/// Validate a base URL against the host/scheme trust policy:
/// - Default (`allow_custom == false`): requires `https://` on `openrouter.ai` / `api.openrouter.ai`.
/// - Explicit opt-in (`allow_custom == true`): allows custom `https://` gateways, and permits
///   plaintext `http://` ONLY for local loopback (`127.0.0.1`, `localhost`, `[::1]`).
pub fn validate_base_url_with_policy(raw: &str, allow_custom: bool) -> Result<String, String> {
    let parsed = parse_http_url(raw)?;
    if !allow_custom {
        if !parsed.is_trusted_openrouter() {
            return Err(format!(
                "untrusted base_url {raw:?}: default policy permits only https://openrouter.ai \
                 (set {DECIDE_ALLOW_CUSTOM_BASE_URL_ENV}=1 or --allow-custom-base-url to opt into a custom gateway)"
            ));
        }
        return Ok(parsed.normalized);
    }

    if parsed.scheme == "http" && !parsed.is_loopback() {
        return Err(format!(
            "plaintext http:// base_url {raw:?} is permitted only for loopback hosts \
             (127.0.0.1, localhost, [::1]); use https:// for remote custom gateways"
        ));
    }
    Ok(parsed.normalized)
}

/// Return `true` when `host` is a trusted OpenRouter host.
pub fn is_trusted_openrouter_host(host: &str) -> bool {
    TRUSTED_OPENROUTER_HOSTS
        .iter()
        .any(|trusted| host.eq_ignore_ascii_case(trusted))
}

/// Return `true` when `host` is a local loopback address (`127.0.0.1`, `localhost`, `[::1]`).
pub fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "[::1]"
}

/// Return `true` if `url` points to a non-OpenRouter custom gateway.
pub fn is_custom_gateway_url(url: &str) -> bool {
    parse_http_url(url)
        .map(|parsed| !parsed.is_trusted_openrouter())
        .unwrap_or(true)
}
