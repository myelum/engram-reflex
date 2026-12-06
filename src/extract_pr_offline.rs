//! Deterministic zero-egress Rust extractor for `pr.v1` diffs and PR summaries.
//!
//! ## Fail-closed ambiguity policy on partial diffs
//! Matching `src/cargo_ffi_scan.rs`, `pr.v1` `uses_unsafe_ffi` is a safety-critical
//! fail-closed gate and the offline scanner receives only diff text (no full-file read).
//! On partial mid-file unified hunks without full enclosing file context, two hunk forms
//! are mathematically indistinguishable from the hunk text alone:
//! 1. Speculative string-boundary continuations (e.g. `let s = "\n+[unsafe { 0 }];\n";`),
//!    which can be either enclosed prose or a pre-hunk byte string indexed by `[unsafe { 0 }]`.
//! 2. Omitted-opener bodiless declarations (e.g. `fn existing();\n+ fn added();\n}`, even
//!    when a git hunk header displays `trait`, because a default trait method may legally
//!    contain a nested `extern "C" { ... }` block), which can be either a trait method or
//!    an omitted-opener foreign block.
//!
//! Any partial hunk lexically consistent with added `unsafe` or foreign FFI items returns
//! `uses_unsafe_ffi: true` (preferring rare conservative false positives over false-clean
//! escapes), while unambiguous safe hunks (plain enclosed prose `let s = "\n+unsafe {}\n";`,
//! traits with `trait` opener in hunk/`&self`/`Self`/type generics/bodies/`async`/`const`,
//! initialized statics, struct/enum fields, or full-file diffs starting at line 1) stay `false`.

use std::collections::BTreeSet;

use crate::cargo_ffi_scan::{CargoTomlScanner, scan_cargo_lock_hunk, scan_cargo_toml_hunk};
use crate::extract_offline::strip_ansi;
use crate::extract_schema::PrV1;
use crate::rust_diff_lexer::{InitialLexState, RustDiffLexer};
use crate::rust_foreign_items::{
    hunk_may_contain_foreign_decl, hunk_may_contain_unambiguous_foreign,
    scan_speculative_extern_block,
};

/// Upper bound on speculative pre-hunk initial states before conservatively flagging uncertainty.
const MAX_HUNK_INITIAL_STATES: usize = 512;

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

/// Extract an enclosing `extern ... {` block header from a git unified diff hunk line
/// (e.g. `@@ -40,3 +40,4 @@ extern "C" {`) so added items inside a foreign block whose
/// opener fell above the hunk are still scanned as foreign declarations.
fn parse_hunk_header_extern_context(header: &str) -> Option<&str> {
    let rest = header.strip_prefix("@@ ")?;
    let close = rest.find("@@")?;
    let ctx = rest[close + 2..].trim();
    if ctx.is_empty() || !ctx.contains("extern") {
        return None;
    }
    let mut lexer = RustDiffLexer::new();
    lexer.lex_line_with_flag(ctx, false);
    lexer.in_extern_block().then_some(ctx)
}

fn detect_unsafe_ffi(text: &str) -> bool {
    let mut raw_lexer = RustDiffLexer::new();
    let mut raw_cargo = CargoTomlScanner::new();
    let mut in_unified_hunk = false;
    let mut hunk_starts_at_line_one = false;
    let mut file_kind = DiffFileKind::Unknown;
    let mut hunk_post_lines: Vec<(bool, &str)> = Vec::new();

    for raw_line in text.lines() {
        if raw_line.starts_with("diff --git ") || raw_line.starts_with("+++ ") {
            if flush_hunk(&mut hunk_post_lines, file_kind, hunk_starts_at_line_one) {
                return true;
            }
            in_unified_hunk = false;
            raw_lexer = RustDiffLexer::new();
            raw_cargo = CargoTomlScanner::new();
            if let Some(kind) = parse_diff_file_kind(raw_line) {
                file_kind = kind;
            }
            continue;
        }
        if raw_line.starts_with("--- ") {
            continue;
        }
        if raw_line.starts_with("@@ ") {
            if flush_hunk(&mut hunk_post_lines, file_kind, hunk_starts_at_line_one) {
                return true;
            }
            in_unified_hunk = true;
            hunk_starts_at_line_one = parse_hunk_new_start(raw_line) == Some(1);
            if matches!(file_kind, DiffFileKind::Rust | DiffFileKind::Unknown)
                && let Some(header_ctx) = parse_hunk_header_extern_context(raw_line)
            {
                hunk_post_lines.push((false, header_ctx));
            }
            continue;
        }

        if in_unified_hunk {
            if let Some(added) = raw_line.strip_prefix('+') {
                hunk_post_lines.push((true, added));
            } else if let Some(ctx) = raw_line.strip_prefix(' ') {
                hunk_post_lines.push((false, ctx));
            }
            continue;
        }

        // Outside unified diff hunks (e.g. raw snippets or PR summaries):
        if raw_line.starts_with('-') && !raw_line.starts_with("- ") {
            continue;
        }
        let line = raw_line.strip_prefix('+').unwrap_or(raw_line);
        if raw_cargo.scan_line(line, true) || raw_lexer.lex_line(line) {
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
    flush_hunk(&mut hunk_post_lines, file_kind, hunk_starts_at_line_one)
}

/// Evaluate a unified diff hunk's post-image (`' '` context + `'+'` added lines) using the
/// appropriate file-kind scanner (`Cargo.toml`, `Cargo.lock`, or Rust).
fn flush_hunk(
    hunk_post_lines: &mut Vec<(bool, &str)>,
    file_kind: DiffFileKind,
    starts_at_line_one: bool,
) -> bool {
    if hunk_post_lines.is_empty() {
        return false;
    }
    let allow_foreign_block = matches!(file_kind, DiffFileKind::Rust | DiffFileKind::Unknown);
    let detected = match file_kind {
        DiffFileKind::CargoToml => scan_cargo_toml_hunk(hunk_post_lines, starts_at_line_one),
        DiffFileKind::CargoLock => scan_cargo_lock_hunk(hunk_post_lines, starts_at_line_one),
        DiffFileKind::Rust | DiffFileKind::Unknown | DiffFileKind::Other => {
            scan_rust_hunk(hunk_post_lines, starts_at_line_one, allow_foreign_block)
        }
    };
    hunk_post_lines.clear();
    detected
}

fn scan_rust_hunk(
    hunk_post_lines: &[(bool, &str)],
    starts_at_line_one: bool,
    allow_foreign_block: bool,
) -> bool {
    if !hunk_post_lines.iter().any(|(is_added, _)| *is_added) {
        return false;
    }
    let mentions_marker = hunk_mentions_unsafe_or_ffi(hunk_post_lines);
    let may_be_foreign = allow_foreign_block && hunk_may_contain_foreign_decl(hunk_post_lines);
    let may_be_unambiguous_foreign = hunk_may_contain_unambiguous_foreign(hunk_post_lines);
    if !mentions_marker && !may_be_foreign && !may_be_unambiguous_foreign {
        return false;
    }
    if !starts_at_line_one && may_be_foreign && scan_speculative_extern_block(hunk_post_lines) {
        return true;
    }
    let Some(candidates) = collect_candidate_initial_states(hunk_post_lines, starts_at_line_one)
    else {
        // Fail closed when added unsafe/FFI markers appear in a hunk exceeding state bounds.
        return mentions_marker || may_be_unambiguous_foreign;
    };
    for init in candidates {
        let mut lexer = RustDiffLexer::with_initial(init);
        let mut found = false;
        for &(is_added, line) in hunk_post_lines {
            if lexer.lex_line_with_flag(line, is_added) {
                found = true;
            }
        }
        if found && !lexer.ended_in_closer_like_string() {
            return true;
        }
    }
    false
}

fn hunk_mentions_unsafe_or_ffi(hunk_post_lines: &[(bool, &str)]) -> bool {
    const TOKENS: [&str; 12] = [
        "unsafe",
        "extern",
        "link",
        "no_mangle",
        "export_name",
        "windows_sys",
        "winapi",
        "libc",
        "win32",
        "filerenameinfoex",
        "setfileinformationbyhandle",
        "createfilew",
    ];
    hunk_post_lines.iter().any(|&(_, line)| {
        let lower = line.to_ascii_lowercase();
        TOKENS.iter().any(|tok| lower.contains(tok))
    })
}

fn collect_candidate_initial_states(
    hunk_post_lines: &[(bool, &str)],
    starts_at_line_one: bool,
) -> Option<Vec<InitialLexState>> {
    let mut states = vec![InitialLexState::Code];
    if starts_at_line_one {
        return Some(states);
    }
    let mut saw_quote = false;
    let mut raw_hashes = BTreeSet::new();
    let mut block_balance: isize = 0;
    let mut max_block_deficit: usize = 0;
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
                raw_hashes.insert(hashes);
            } else if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
                block_balance = block_balance.saturating_add(1);
                i += 2;
                continue;
            } else if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
                block_balance = block_balance.saturating_sub(1);
                if block_balance < 0 {
                    max_block_deficit = max_block_deficit.max(block_balance.unsigned_abs());
                }
                i += 2;
                continue;
            }
            i += 1;
        }
    }
    let extra_states = usize::from(saw_quote)
        .saturating_add(raw_hashes.len())
        .saturating_add(max_block_deficit);
    if extra_states > MAX_HUNK_INITIAL_STATES {
        return None;
    }
    if saw_quote {
        states.push(InitialLexState::InNormalString);
        for hashes in raw_hashes {
            states.push(InitialLexState::InRawString(hashes));
        }
    }
    for depth in 1..=max_block_deficit {
        states.push(InitialLexState::InBlockComment(depth));
    }
    Some(states)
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
