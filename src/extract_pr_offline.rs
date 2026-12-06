//! Deterministic zero-egress Rust extractor for `pr.v1` diffs and PR summaries.

use std::collections::BTreeSet;

use crate::extract_offline::strip_ansi;
use crate::extract_schema::PrV1;

/// Deterministic `<5ms` Rust extractor for `pr.v1` diffs and PR summaries.
pub fn extract_pr_v1_offline(raw: &str) -> Result<PrV1, String> {
    let clean = strip_ansi(raw);
    let out = PrV1 {
        touched_crates: extract_touched_crates(&clean),
        uses_unsafe_ffi: detect_unsafe_ffi(&clean),
        requires_windows_test: detect_windows_requirement(&clean),
        breaking_api_change: detect_breaking_api_change(&clean),
    };
    out.validate()?;
    Ok(out)
}

fn extract_touched_crates(text: &str) -> Vec<String> {
    let mut crates = BTreeSet::new();
    let mut search = text;
    while let Some(idx) = search.find("crates/") {
        let after = &search[idx + "crates/".len()..];
        let name_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            .count();
        if name_len > 0 {
            crates.insert(after[..name_len].to_owned());
        }
        search = &after[name_len..];
    }
    crates.into_iter().collect()
}

/// String-literal-aware comment stripper for a single source/diff line.
///
/// Respects `"..."` (with `\"` / `\\` escapes), raw strings `r#"..."#` / `r"..."`,
/// and character literals (`'/'`, `'\''`) so `"http://..."` or `"/*"` inside string
/// literals never truncates subsequent code like `unsafe { ... }`.
fn strip_line_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let b = line.as_bytes();
    let mut i = 0;

    while i < b.len() {
        // Raw string literal: r"..." or r#"..."# (preceded by non-identifier byte)
        if b[i] == b'r'
            && (i == 0 || !is_ident_byte(b[i - 1]))
            && let Some(end) = scan_raw_string_end(b, i)
        {
            out.push_str(&line[i..end]);
            i = end;
            continue;
        }
        // Regular double-quoted string literal
        if b[i] == b'"' {
            let start = i;
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if b[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&line[start..i]);
            continue;
        }
        // Short char literal ('/' or '\'') without mistaking lifetimes like 'a / 'static
        if b[i] == b'\''
            && let Some(end) = scan_char_literal_end(b, i)
        {
            out.push_str(&line[i..end]);
            i = end;
            continue;
        }
        // Line comment outside string literals
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            break;
        }
        // Block comment outside string literals
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = if i + 1 < b.len() { i + 2 } else { b.len() };
            out.push(' ');
            continue;
        }
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn scan_raw_string_end(b: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    let mut hashes = 0usize;
    while j < b.len() && b[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= b.len() || b[j] != b'"' {
        return None;
    }
    j += 1;
    while j < b.len() {
        if b[j] == b'"' {
            let mut matched = 0;
            while matched < hashes && j + 1 + matched < b.len() && b[j + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some(j + 1 + hashes);
            }
        }
        j += 1;
    }
    Some(b.len())
}

fn scan_char_literal_end(b: &[u8], start: usize) -> Option<usize> {
    if start + 2 < b.len() && b[start + 1] != b'\\' && b[start + 2] == b'\'' {
        return Some(start + 3);
    }
    if start + 3 < b.len() && b[start + 1] == b'\\' && b[start + 3] == b'\'' {
        return Some(start + 4);
    }
    None
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Token-aware check for Rust `unsafe` keyword followed by optional whitespace and
/// `{` or `fn`/`impl`/`trait`/`extern` (catches `unsafe{`, `unsafe {`, `unsafe  fn`, etc.).
fn has_unsafe_keyword_token(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut idx = 0;
    while let Some(rel) = code[idx..].find("unsafe") {
        let pos = idx + rel;
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_pos = pos + "unsafe".len();
        let after_ok = after_pos >= bytes.len() || !is_ident_byte(bytes[after_pos]);
        if before_ok && after_ok {
            let rest = code[after_pos..].trim_start();
            if rest.starts_with('{')
                || starts_with_keyword(rest, "fn")
                || starts_with_keyword(rest, "impl")
                || starts_with_keyword(rest, "trait")
                || starts_with_keyword(rest, "extern")
            {
                return true;
            }
        }
        idx = after_pos;
    }
    false
}

fn starts_with_keyword(rest: &str, kw: &str) -> bool {
    let Some(tail) = rest.strip_prefix(kw) else {
        return false;
    };
    tail.as_bytes().first().is_none_or(|b| !is_ident_byte(*b))
}

fn detect_unsafe_ffi(text: &str) -> bool {
    const FFI_MARKERS: [&str; 11] = [
        "extern \"c\"",
        "extern \"system\"",
        "windows_sys",
        "windows-sys",
        "windows::win32",
        "winapi::",
        "libc::",
        "#[link(",
        "filerenameinfoex",
        "setfileinformationbyhandle",
        "createfilew",
    ];
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('-') && !trimmed.starts_with("---") && !trimmed.starts_with("- ") {
            continue;
        }
        let code_only = strip_line_comments(trimmed).to_ascii_lowercase();
        if code_only.contains("forbid(unsafe_code)") {
            continue;
        }
        if has_unsafe_keyword_token(&code_only) || FFI_MARKERS.iter().any(|m| code_only.contains(m))
        {
            return true;
        }
        let full_lower = trimmed.to_ascii_lowercase();
        if full_lower.contains("unsafe ffi")
            && !full_lower.contains("no unsafe")
            && !full_lower.contains("zero unsafe")
        {
            return true;
        }
    }
    false
}

fn detect_windows_requirement(text: &str) -> bool {
    let lower = text.to_ascii_lowercase().replace('\\', "/");
    const MARKERS: [&str; 22] = [
        "_windows.rs",
        "/windows/",
        "src/windows",
        "windows.rs",
        "cfg(windows)",
        "target_os = \"windows\"",
        "windows_sys",
        "windows-sys",
        "windows::",
        "winapi",
        "win32",
        "win64",
        "ntfs",
        "winvm",
        "windows 11",
        "windows-msvc",
        "windows-gnu",
        ".ps1",
        ".cmd",
        "filerenameinfo",
        "error_sharing_violation",
        "os error 32",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

fn detect_breaking_api_change(text: &str) -> bool {
    // Check actual diff removal of public items FIRST so prose/comments cannot hide a break.
    for line in text.lines() {
        if let Some(removed) = line.strip_prefix('-')
            && !removed.starts_with('-')
        {
            let r = removed.trim_start();
            if r.starts_with("pub fn ")
                || r.starts_with("pub struct ")
                || r.starts_with("pub enum ")
                || r.starts_with("pub trait ")
                || r.starts_with("pub type ")
                || r.starts_with("pub mod ")
            {
                return true;
            }
        }
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("breaking change:") || lower.contains("breaking api change: true")
}
