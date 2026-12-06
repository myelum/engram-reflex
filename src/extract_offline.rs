//! Deterministic zero-egress Rust extractors for `failure.v1` and `pr.v1`, plus
//! ANSI escape stripping.

use std::collections::BTreeSet;

use crate::extract_schema::{FailureV1, PrV1};

/// Strip ANSI CSI/OSC escape sequences from raw terminal logs.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'[' => {
                    i += 2;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    continue;
                }
                b']' => {
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                _ => {
                    i += 2;
                    continue;
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Deterministic `<5ms` Rust extractor for `failure.v1`.
///
/// Strictly ignores compiler `warning:` blocks so green builds with harmless warnings
/// return all-`null` fields without hallucination.
pub fn extract_failure_v1_offline(raw: &str) -> FailureV1 {
    let clean = strip_ansi(raw);
    let mut out = FailureV1::default();
    let mut in_warning_block = false;
    let mut in_error_block = false;
    let mut saw_test_attr_in_error = false;
    let mut fallback_os_error: Option<String> = None;

    for raw_line in clean.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            in_warning_block = false;
            continue;
        }
        if is_warning_header(trimmed) {
            in_warning_block = true;
            in_error_block = false;
            saw_test_attr_in_error = false;
            continue;
        }
        if is_error_or_failure_header(trimmed) {
            in_error_block = true;
            in_warning_block = false;
        }
        if in_warning_block {
            continue;
        }

        if out.error_code.is_none() {
            if let Some(code) = parse_rustc_error_code(trimmed) {
                out.error_code = Some(code);
                in_error_block = true;
            } else if let Some(win_err) = parse_win32_error_code(trimmed) {
                out.error_code = Some(win_err);
                in_error_block = true;
            } else if fallback_os_error.is_none()
                && let Some(os_err) = parse_os_error_code(trimmed)
            {
                fallback_os_error = Some(os_err);
            }
        }

        if let Some(info) = parse_panic_line(trimmed) {
            in_error_block = true;
            if out.failing_test.is_none() {
                out.failing_test = info.test_name;
            }
            if out.primary_file.is_none()
                && let Some((file, line)) = info.location
            {
                out.primary_file = Some(file);
                out.line_number = Some(line);
            }
        }

        if out.failing_test.is_none()
            && let Some(test_name) = parse_failed_test_line(trimmed)
        {
            out.failing_test = Some(test_name);
            in_error_block = true;
        }

        if in_error_block {
            if out.primary_file.is_none()
                && let Some((file, line)) = parse_arrow_location(trimmed)
            {
                out.primary_file = Some(file);
                out.line_number = Some(line);
            }
            if trimmed.contains("#[test]") || trimmed.contains("#[tokio::test]") {
                saw_test_attr_in_error = true;
            } else if out.failing_test.is_none()
                && let Some(fn_name) = parse_test_fn_in_snippet(trimmed, saw_test_attr_in_error)
            {
                out.failing_test = Some(fn_name);
                saw_test_attr_in_error = false;
            }
        }
    }

    if out.error_code.is_none() && (in_error_block || out.failing_test.is_some()) {
        out.error_code = fallback_os_error;
    }
    out
}

/// Deterministic `<5ms` Rust extractor for `pr.v1` diffs and PR summaries.
pub fn extract_pr_v1_offline(raw: &str) -> PrV1 {
    let clean = strip_ansi(raw);
    let touched_crates = extract_touched_crates(&clean);
    let uses_unsafe_ffi = detect_unsafe_ffi(&clean);
    let requires_windows_test = detect_windows_requirement(&clean);
    let breaking_api_change = detect_breaking_api_change(&clean);

    PrV1 {
        touched_crates,
        uses_unsafe_ffi,
        requires_windows_test,
        breaking_api_change,
    }
}

fn is_warning_header(trimmed: &str) -> bool {
    trimmed.starts_with("warning:") || trimmed.starts_with("warning[")
}

fn is_error_or_failure_header(trimmed: &str) -> bool {
    trimmed.starts_with("error[")
        || trimmed.starts_with("error:")
        || trimmed.contains("panicked at")
        || trimmed.starts_with("FAIL [")
        || (trimmed.starts_with("test ") && trimmed.ends_with("FAILED"))
        || trimmed.starts_with("failures:")
}

fn parse_rustc_error_code(line: &str) -> Option<String> {
    let idx = line.find("error[E")?;
    let rest = &line[idx + 6..];
    let end = rest.find(']')?;
    let code = &rest[..end];
    if code.len() == 5 && code.starts_with('E') && code[1..].bytes().all(|b| b.is_ascii_digit()) {
        return Some(code.to_owned());
    }
    None
}

fn parse_win32_error_code(line: &str) -> Option<String> {
    let idx = line.find("ERROR_")?;
    let rest = &line[idx..];
    let len = rest
        .bytes()
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        .count();
    if len >= 8 {
        Some(rest[..len].to_owned())
    } else {
        None
    }
}

fn parse_os_error_code(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find("os error ")?;
    let rest = &line[idx + 9..];
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len > 0 {
        Some(format!("os error {}", &rest[..digits_len]))
    } else {
        None
    }
}

struct PanicInfo {
    test_name: Option<String>,
    location: Option<(String, u64)>,
}

fn parse_panic_line(line: &str) -> Option<PanicInfo> {
    let panic_idx = line.find("panicked at ")?;
    let test_name = line.find("thread '").and_then(|start| {
        let rest = &line[start + 8..];
        let end = rest.find('\'')?;
        let raw_name = rest[..end].trim();
        (!raw_name.is_empty() && raw_name != "main").then(|| short_test_name(raw_name))
    });
    let location = parse_file_line_from_text(&line[panic_idx + "panicked at ".len()..]);
    Some(PanicInfo {
        test_name,
        location,
    })
}

fn parse_failed_test_line(line: &str) -> Option<String> {
    if let Some(rest) = line.strip_prefix("test ")
        && let Some(name_part) = rest.strip_suffix(" ... FAILED")
    {
        let trimmed = name_part.trim();
        if !trimmed.is_empty() {
            return Some(short_test_name(trimmed));
        }
    }
    if line.starts_with("FAIL [")
        && let Some(bracket_end) = line.find(']')
    {
        let after = line[bracket_end + 1..].trim();
        if let Some(last_tok) = after.split_whitespace().last() {
            return Some(short_test_name(last_tok));
        }
    }
    None
}

fn parse_arrow_location(line: &str) -> Option<(String, u64)> {
    let idx = line.find("--> ")?;
    parse_file_line_from_text(&line[idx + 4..])
}

fn parse_file_line_from_text(text: &str) -> Option<(String, u64)> {
    for raw_token in text.split_whitespace() {
        let token =
            raw_token.trim_matches(|c: char| matches!(c, '\'' | '"' | ',' | '(' | ')' | ':'));
        if let Some(loc) = split_path_and_line(token) {
            return Some(loc);
        }
    }
    None
}

fn split_path_and_line(token: &str) -> Option<(String, u64)> {
    let parts: Vec<&str> = token.split(':').collect();
    if parts.len() < 2 {
        return None;
    }
    // Handle `path/file.rs:142:17` or `C:\path\file.rs:142:17`
    let (file_parts, line_str) = if parts.len() >= 3
        && parts[parts.len() - 1].bytes().all(|b| b.is_ascii_digit())
        && parts[parts.len() - 2].bytes().all(|b| b.is_ascii_digit())
    {
        (&parts[..parts.len() - 2], parts[parts.len() - 2])
    } else if parts[parts.len() - 1].bytes().all(|b| b.is_ascii_digit()) {
        (&parts[..parts.len() - 1], parts[parts.len() - 1])
    } else {
        return None;
    };
    let line_num = line_str.parse::<u64>().ok()?;
    if line_num == 0 {
        return None;
    }
    let path = file_parts.join(":").replace('\\', "/");
    if path.contains('.') && !path.starts_with("http") {
        Some((path, line_num))
    } else {
        None
    }
}

fn parse_test_fn_in_snippet(line: &str, saw_test_attr: bool) -> Option<String> {
    let idx = line.find("fn ")?;
    let rest = &line[idx + 3..];
    let name_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if name_len == 0 {
        return None;
    }
    let name = &rest[..name_len];
    if saw_test_attr || name.starts_with("test_") || line.contains("test ") {
        Some(name.to_owned())
    } else {
        None
    }
}

fn short_test_name(raw: &str) -> String {
    raw.rsplit("::")
        .next()
        .unwrap_or(raw)
        .trim_matches(|c: char| matches!(c, '\'' | '"' | ',' | ')'))
        .to_owned()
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

fn detect_unsafe_ffi(text: &str) -> bool {
    const MARKERS: [&str; 13] = [
        "unsafe {",
        "unsafe fn",
        "unsafe impl",
        "unsafe ffi",
        "extern \"c\"",
        "extern \"system\"",
        "windows_sys",
        "windows-sys",
        "windows::win32",
        "libc::",
        "filerenameinfoex",
        "setfileinformationbyhandle",
        "createfilew",
    ];
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('-') && !trimmed.starts_with("---") && !trimmed.starts_with("- ") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("no unsafe")
            || lower.contains("zero unsafe")
            || lower.contains("forbid(unsafe_code)")
        {
            continue;
        }
        if MARKERS.iter().any(|m| lower.contains(m)) {
            return true;
        }
    }
    false
}

fn detect_windows_requirement(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const MARKERS: [&str; 12] = [
        "_windows.rs",
        "cfg(windows)",
        "target_os = \"windows\"",
        "windows_sys",
        "windows-sys",
        "win32",
        "ntfs",
        "winvm",
        "windows 11",
        "windows-msvc",
        "filerenameinfo",
        "error_sharing_violation",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

fn detect_breaking_api_change(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("breaking change:") || lower.contains("breaking api change: true") {
        return true;
    }
    let explicit_safe = lower.contains("no public api")
        || lower.contains("no breaking")
        || lower.contains("zero breaking")
        || lower.contains("unchanged public")
        || lower.contains("public signatures unchanged");
    if explicit_safe {
        return false;
    }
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
            {
                return true;
            }
        }
    }
    false
}
