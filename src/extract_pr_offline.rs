//! Deterministic zero-egress Rust extractor for `pr.v1` diffs and PR summaries.

use std::collections::BTreeSet;

use crate::cargo_ffi_scan::{is_cargo_lock_ffi_line, is_cargo_toml_ffi_dep_line};
use crate::extract_offline::strip_ansi;
use crate::extract_schema::PrV1;
use crate::rust_diff_lexer::{InitialLexState, RustDiffLexer};

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffFileKind {
    Unknown,
    Rust,
    CargoToml,
    CargoLock,
    Other,
}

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

fn parse_diff_file_kind(raw_line: &str) -> Option<DiffFileKind> {
    let raw_path = if let Some(rest) = raw_line.strip_prefix("+++ ") {
        let candidate = rest.split('\t').next().unwrap_or(rest).trim();
        if candidate == "/dev/null" {
            return None;
        }
        candidate.strip_prefix("b/").unwrap_or(candidate)
    } else {
        let rest = raw_line.strip_prefix("diff --git ")?;
        let candidate = rest
            .split(" b/")
            .nth(1)
            .or_else(|| rest.split_whitespace().last())
            .unwrap_or("")
            .trim();
        candidate.strip_prefix("b/").unwrap_or(candidate)
    };
    let lower = raw_path.to_ascii_lowercase().replace('\\', "/");
    if lower == "cargo.toml" || lower.ends_with("/cargo.toml") {
        Some(DiffFileKind::CargoToml)
    } else if lower == "cargo.lock" || lower.ends_with("/cargo.lock") {
        Some(DiffFileKind::CargoLock)
    } else if lower.ends_with(".rs") {
        Some(DiffFileKind::Rust)
    } else {
        Some(DiffFileKind::Other)
    }
}

fn parse_hunk_new_start(header: &str) -> Option<usize> {
    let plus_pos = header.find('+')?;
    let rest = &header[plus_pos + 1..];
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    (digits > 0)
        .then(|| rest[..digits].parse::<usize>().ok())
        .flatten()
}

fn detect_unsafe_ffi(text: &str) -> bool {
    let mut raw_lexer = RustDiffLexer::new();
    let mut in_unified_hunk = false;
    let mut hunk_starts_at_line_one = false;
    let mut file_kind = DiffFileKind::Unknown;
    let mut hunk_post_lines: Vec<(bool, &str)> = Vec::new();

    for raw_line in text.lines() {
        if raw_line.starts_with("diff --git ") || raw_line.starts_with("+++ ") {
            if flush_rust_hunk(&mut hunk_post_lines, hunk_starts_at_line_one) {
                return true;
            }
            in_unified_hunk = false;
            raw_lexer = RustDiffLexer::new();
            if let Some(kind) = parse_diff_file_kind(raw_line) {
                file_kind = kind;
            }
            continue;
        }
        if raw_line.starts_with("--- ") {
            continue;
        }
        if raw_line.starts_with("@@ ") {
            if flush_rust_hunk(&mut hunk_post_lines, hunk_starts_at_line_one) {
                return true;
            }
            in_unified_hunk = true;
            hunk_starts_at_line_one = parse_hunk_new_start(raw_line) == Some(1);
            continue;
        }

        if in_unified_hunk {
            match file_kind {
                DiffFileKind::CargoToml => {
                    if let Some(added) = raw_line.strip_prefix('+')
                        && is_cargo_toml_ffi_dep_line(added)
                    {
                        return true;
                    }
                }
                DiffFileKind::CargoLock => {
                    if let Some(added) = raw_line.strip_prefix('+')
                        && is_cargo_lock_ffi_line(added)
                    {
                        return true;
                    }
                }
                DiffFileKind::Rust | DiffFileKind::Unknown | DiffFileKind::Other => {
                    if let Some(added) = raw_line.strip_prefix('+') {
                        hunk_post_lines.push((true, added));
                    } else if let Some(ctx) = raw_line.strip_prefix(' ') {
                        hunk_post_lines.push((false, ctx));
                    }
                }
            }
            continue;
        }

        // Outside unified diff hunks (e.g. raw snippets or PR summaries):
        if raw_line.starts_with('-') && !raw_line.starts_with("- ") {
            continue;
        }
        let line = raw_line.strip_prefix('+').unwrap_or(raw_line);
        if is_cargo_toml_ffi_dep_line(line) || raw_lexer.lex_line(line) {
            return true;
        }
        if file_kind != DiffFileKind::Rust {
            let lower = line.to_ascii_lowercase();
            if lower.contains("unsafe ffi")
                && !lower.contains("no unsafe")
                && !lower.contains("zero unsafe")
            {
                return true;
            }
        }
    }
    flush_rust_hunk(&mut hunk_post_lines, hunk_starts_at_line_one)
}

/// Evaluate a unified diff hunk's post-image (`' '` context + `'+'` added lines) across all
/// syntactically plausible pre-hunk lexer states (P1-3).
fn flush_rust_hunk(hunk_post_lines: &mut Vec<(bool, &str)>, starts_at_line_one: bool) -> bool {
    if hunk_post_lines.is_empty() {
        return false;
    }
    let candidates = collect_candidate_initial_states(hunk_post_lines, starts_at_line_one);
    for init in candidates {
        let mut lexer = RustDiffLexer::with_initial(init);
        for &(is_added, line) in hunk_post_lines.iter() {
            if lexer.lex_line_with_flag(line, is_added) {
                hunk_post_lines.clear();
                return true;
            }
            if lexer.is_invalid() {
                break;
            }
        }
    }
    hunk_post_lines.clear();
    false
}

fn collect_candidate_initial_states(
    hunk_post_lines: &[(bool, &str)],
    starts_at_line_one: bool,
) -> Vec<InitialLexState> {
    let mut states = vec![InitialLexState::Code];
    if starts_at_line_one {
        return states;
    }
    let mut saw_quote = false;
    let mut raw_hashes = BTreeSet::new();
    let mut block_closers = 0usize;
    for &(_, line) in hunk_post_lines {
        let b = line.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'"' {
                saw_quote = true;
                let mut hashes = 0usize;
                while i + 1 + hashes < b.len() && b[i + 1 + hashes] == b'#' {
                    hashes += 1;
                }
                if raw_hashes.len() < 16 {
                    raw_hashes.insert(hashes);
                }
            } else if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
                block_closers = block_closers.saturating_add(1);
                i += 2;
                continue;
            }
            i += 1;
        }
    }
    if saw_quote {
        states.push(InitialLexState::InNormalString);
        for hashes in raw_hashes {
            states.push(InitialLexState::InRawString(hashes));
        }
    }
    for depth in 1..=block_closers.min(4) {
        states.push(InitialLexState::InBlockComment(depth));
    }
    states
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
