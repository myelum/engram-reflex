//! Deterministic TOML/lockfile FFI dependency scanner for offline `pr.v1` extraction.
//!
//! Detects direct `Cargo.toml` keys (`windows-sys = ...`), dependency table headers
//! (`[dependencies.windows-sys]`), renamed dependencies (`sys = { package = "windows-sys" }`,
//! `package = "windows-sys"`, `sys.package = "windows-sys"`), and `Cargo.lock` entries
//! (`name = "windows-sys"`, `"windows-sys 0.59.0"`), while ignoring `#` comments and prose.

const FFI_CRATES: [&str; 14] = [
    "windows-sys",
    "windows-targets",
    "windows-core",
    "windows",
    "winapi",
    "libc",
    "bindgen",
    "cxx",
    "cc",
    "libloading",
    "pyo3",
    "jni",
    "napi",
    "libffi",
];

fn is_ffi_crate_name(raw: &str) -> bool {
    let normalized = raw.trim().to_ascii_lowercase().replace('_', "-");
    FFI_CRATES.contains(&normalized.as_str())
}

/// Detect FFI crate additions in `Cargo.toml` (direct keys, `[...dependencies.<crate>]`
/// headers, and renamed `package = "<crate>"` inline/table/dotted keys), ignoring comments.
pub(crate) fn is_cargo_toml_ffi_dep_line(line: &str) -> bool {
    let clean = strip_toml_comment(line).trim();
    if clean.is_empty() {
        return false;
    }
    if clean.starts_with('[') && clean.ends_with(']') {
        let inner = clean.trim_matches(|c| c == '[' || c == ']').trim();
        let segments = split_toml_dotted_segments(inner);
        for pair in segments.windows(2) {
            let section = unquote_toml_token(pair[0]).to_ascii_lowercase();
            if matches!(
                section.as_str(),
                "dependencies" | "dev-dependencies" | "build-dependencies"
            ) && is_ffi_crate_name(unquote_toml_token(pair[1]))
            {
                return true;
            }
        }
        return false;
    }
    if toml_assigned_string_for_key(clean, "package").is_some_and(is_ffi_crate_name) {
        return true;
    }
    if let Some((lhs, _)) = clean.split_once('=') {
        let first_seg = split_toml_dotted_segments(lhs.trim())
            .into_iter()
            .next()
            .unwrap_or("");
        if is_ffi_crate_name(unquote_toml_token(first_seg)) {
            return true;
        }
    }
    false
}

/// Detect FFI crate additions in `Cargo.lock` (`name = "<crate>"` and `"<crate> ..."` entries).
pub(crate) fn is_cargo_lock_ffi_line(line: &str) -> bool {
    let clean = strip_toml_comment(line).trim();
    if clean.is_empty() {
        return false;
    }
    if toml_assigned_string_for_key(clean, "name").is_some_and(is_ffi_crate_name) {
        return true;
    }
    if let Some(inner) = clean
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix("\",").or_else(|| s.strip_suffix('"')))
        && let Some(crate_name) = inner.split_whitespace().next()
        && is_ffi_crate_name(crate_name)
    {
        return true;
    }
    false
}

/// Strip an unquoted TOML `# ...` comment while preserving `#` inside `"..."` and `'...'`.
fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'"') => {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
            }
            Some(b'\'') => {
                if b == b'\'' {
                    quote = None;
                }
            }
            Some(_) => {}
            None => {
                if b == b'#' {
                    return &line[..i];
                }
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                }
            }
        }
        i += 1;
    }
    line
}

fn unquote_toml_token(tok: &str) -> &str {
    let t = tok.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Scan unquoted TOML text for `<target_key> = "<value>"` or `<target_key> = '<value>'`
/// without matching inside string values.
fn toml_assigned_string_for_key<'a>(clean: &'a str, target_key: &str) -> Option<&'a str> {
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            i = skip_toml_quoted(bytes, i);
            continue;
        }
        let is_key_boundary = i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'{' | b',' | b'.');
        if is_key_boundary && is_toml_key_char(b) {
            let start = i;
            while i < bytes.len() && is_toml_key_char(bytes[i]) {
                i += 1;
            }
            if clean[start..i].eq_ignore_ascii_case(target_key) {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                        let end = skip_toml_quoted(bytes, j);
                        if end >= j + 2 {
                            return Some(&clean[j + 1..end - 1]);
                        }
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    None
}

fn skip_toml_quoted(bytes: &[u8], start: usize) -> usize {
    let q = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if q == b'"' && bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == q {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn is_toml_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn split_toml_dotted_segments(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = skip_toml_quoted(bytes, i);
            continue;
        }
        if bytes[i] == b'.' {
            out.push(text[start..i].trim());
            start = i + 1;
        }
        i += 1;
    }
    if start <= text.len() {
        out.push(text[start..].trim());
    }
    out
}
