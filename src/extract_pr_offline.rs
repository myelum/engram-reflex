//! Deterministic zero-egress Rust extractor for `pr.v1` diffs and PR summaries.

use std::collections::BTreeSet;

use crate::extract_offline::strip_ansi;
use crate::extract_schema::PrV1;
use crate::rust_diff_lexer::{RustDiffLexer, StringMode};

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

/// Detect FFI crate additions in `Cargo.toml` dependency lines (stripping `#` comments).
fn is_cargo_toml_ffi_dep_line(line: &str) -> bool {
    let without_comment = line.split('#').next().unwrap_or(line).trim();
    if without_comment.is_empty() {
        return false;
    }
    let lower = without_comment.to_ascii_lowercase();
    const FFI_DEPS: [&str; 7] = [
        "windows-sys",
        "windows_sys",
        "winapi",
        "libc",
        "bindgen",
        "cxx",
        "cc",
    ];
    for dep in FFI_DEPS {
        if let Some(rest) = lower.strip_prefix(dep) {
            let trimmed = rest.trim_start();
            if trimmed.starts_with('=') || trimmed.starts_with('.') {
                return true;
            }
        }
    }
    false
}

fn detect_unsafe_ffi(text: &str) -> bool {
    let mut lexer = RustDiffLexer::new();
    let mut in_unified_hunk = false;
    let mut in_cargo_toml = false;
    let mut in_rust_file = false;
    let mut hunk_added_lines: Vec<&str> = Vec::new();

    for raw_line in text.lines() {
        if raw_line.starts_with("diff --git ") || raw_line.starts_with("+++ ") {
            if flush_unclosed_hunk(&mut lexer, &mut hunk_added_lines) {
                return true;
            }
            in_unified_hunk = false;
            let lower = raw_line.to_ascii_lowercase();
            in_cargo_toml = lower.ends_with("cargo.toml");
            in_rust_file = lower.ends_with(".rs");
            continue;
        }
        if raw_line.starts_with("--- ") {
            continue;
        }
        if raw_line.starts_with("@@ ") {
            if flush_unclosed_hunk(&mut lexer, &mut hunk_added_lines) {
                return true;
            }
            in_unified_hunk = true;
            continue;
        }

        // Inside a unified diff hunk, only scan added `+` lines so context lines closing
        // pre-hunk multiline literals cannot invert string state onto added code (P1-3).
        if in_unified_hunk {
            let Some(added) = raw_line.strip_prefix('+') else {
                continue;
            };
            if in_cargo_toml {
                if is_cargo_toml_ffi_dep_line(added) {
                    return true;
                }
                continue;
            }
            hunk_added_lines.push(added);
            if lexer.lex_line(added) {
                return true;
            }
            continue;
        }

        // Outside unified diff hunks (e.g. raw snippets or PR summaries):
        if raw_line.starts_with('-') && !raw_line.starts_with("- ") {
            continue;
        }
        let line = raw_line.strip_prefix('+').unwrap_or(raw_line);
        if is_cargo_toml_ffi_dep_line(line) || lexer.lex_line(line) {
            return true;
        }
        if !in_rust_file {
            let lower = line.to_ascii_lowercase();
            if lower.contains("unsafe ffi")
                && !lower.contains("no unsafe")
                && !lower.contains("zero unsafe")
            {
                return true;
            }
        }
    }
    flush_unclosed_hunk(&mut lexer, &mut hunk_added_lines)
}

/// If a hunk ended with an unclosed string OR began with an added line closing a pre-hunk
/// multiline literal (even if a later added line opened a new multiline literal), rescan
/// added lines conservatively so an unmatched delimiter can never hide subsequent `unsafe`.
fn flush_unclosed_hunk(lexer: &mut RustDiffLexer, hunk_added_lines: &mut Vec<&str>) -> bool {
    let had_unclosed_string = lexer.string_mode.is_some();
    lexer.reset();
    let closer_tail = hunk_added_lines
        .first()
        .and_then(|first| pre_hunk_closer_tail(first));
    if had_unclosed_string || closer_tail.is_some() {
        let mut recovery = RustDiffLexer::new();
        let start_idx = if let Some(tail) = closer_tail {
            if recovery.lex_line(tail) {
                return true;
            }
            if recovery.string_mode.is_some() {
                recovery.reset();
            }
            1
        } else {
            0
        };
        for &added in &hunk_added_lines[start_idx..] {
            if recovery.lex_line(added) {
                return true;
            }
            if recovery.string_mode.is_some() {
                recovery.reset();
            }
        }
    }
    hunk_added_lines.clear();
    false
}

fn pre_hunk_closer_tail(line: &str) -> Option<&str> {
    let mut probe = RustDiffLexer::new();
    if probe.lex_line(line) || !matches!(probe.string_mode, Some(StringMode::Normal { .. })) {
        return None;
    }
    let last_quote = line.rfind('"')?;
    let tail = line[last_quote + 1..].trim_start_matches('#').trim();
    let looks_like_closer = tail.starts_with(';')
        || tail.starts_with(',')
        || tail.starts_with(')')
        || tail.starts_with(']')
        || tail.starts_with('}')
        || tail.starts_with('.')
        || tail.starts_with("//");
    looks_like_closer.then_some(tail)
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
