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

/// Strip inline `/* ... */` and `// ...` comments from a single line so comments like
/// `unsafe { /* no unsafe */ }` can never mask real unsafe/FFI code tokens.
fn strip_line_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                break;
            }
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

fn detect_unsafe_ffi(text: &str) -> bool {
    const CODE_MARKERS: [&str; 15] = [
        "unsafe {",
        "unsafe fn",
        "unsafe impl",
        "unsafe extern",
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
        if CODE_MARKERS.iter().any(|m| code_only.contains(m)) {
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
