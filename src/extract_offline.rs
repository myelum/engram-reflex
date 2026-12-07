//! Deterministic zero-egress Rust extractors for `failure.v1` and `pr.v1`, plus
//! ANSI escape stripping.
//!
//! Anti-false-clean invariant (P1-8):
//! - `failure.v1`: harmless compiler warnings in green builds return all-`null`;
//!   if unresolved failure evidence (`error:`, `FAILED`, `panic`, `linker`, `exit status`,
//!   etc.) is present without extractable structured fields, fail closed with an error
//!   instead of returning a misleading all-`null` "clean" result.
//! - `pr.v1`: safety booleans strip comments before evaluating code tokens so comments like
//!   `unsafe { /* no unsafe */ }` can never suppress `uses_unsafe_ffi`, and Windows path
//!   detection covers `src/windows/`, `_windows.rs`, `.ps1`, Win32/NTFS markers broadly.

pub use crate::extract_pr_offline::extract_pr_v1_offline;
use crate::extract_schema::FailureV1;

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
/// Ignores compiler `warning:` blocks so green builds with harmless warnings return all-`null`.
/// Returns `Err` (fail closed) when failure evidence is detected but no structured field can be
/// extracted, preventing callers (`--data-only`) from mistaking an unparsed failure for a clean run.
pub fn extract_failure_v1_offline(raw: &str) -> Result<FailureV1, String> {
    let clean = strip_ansi(raw);
    let mut out = FailureV1::default();
    let mut in_warning_block = false;
    let mut in_error_block = false;
    let mut saw_failure_evidence = false;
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
        if in_warning_block && is_warning_source_snippet_line(trimmed) {
            // Quoted source lines (e.g. `12 | let msg = "panicked at";`) and caret underlines
            // inside an active rustc warning block are not failure diagnostics (P2-1).
            continue;
        }
        if is_error_or_failure_header(trimmed) {
            in_error_block = true;
            in_warning_block = false;
            saw_failure_evidence = true;
        } else if has_unresolved_failure_evidence(trimmed) {
            // Detect real failure markers regardless of warning-block state or prefixes
            // like `| linker failed` or `= note: undefined reference to ...` (P1-4).
            saw_failure_evidence = true;
            in_warning_block = false;
            in_error_block = true;
        } else if in_warning_block {
            // Skip remaining benign continuation lines (e.g. `--> file:line`, `= note: #[warn(...)]`).
            continue;
        }

        extract_error_codes(
            trimmed,
            &mut out,
            &mut in_error_block,
            &mut fallback_os_error,
        );

        if let Some(info) = parse_panic_line(trimmed) {
            in_error_block = true;
            saw_failure_evidence = true;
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
            saw_failure_evidence = true;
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

    if saw_failure_evidence && out.is_all_null() {
        return Err(
            "unresolved failure evidence detected in log without parseable error_code, file/line, or failing_test (fail-closed)"
                .to_owned(),
        );
    }

    out.validate()?;
    Ok(out)
}

fn extract_error_codes(
    trimmed: &str,
    out: &mut FailureV1,
    in_error_block: &mut bool,
    fallback_os_error: &mut Option<String>,
) {
    if out.error_code.is_some() {
        return;
    }
    if let Some(code) = parse_rustc_error_code(trimmed) {
        out.error_code = Some(code);
        *in_error_block = true;
    } else if let Some(win_err) = parse_win32_error_code(trimmed) {
        out.error_code = Some(win_err);
        *in_error_block = true;
    } else if fallback_os_error.is_none()
        && let Some(os_err) = parse_os_error_code(trimmed)
    {
        *fallback_os_error = Some(os_err);
    }
}

fn is_warning_header(trimmed: &str) -> bool {
    trimmed.starts_with("warning:") || trimmed.starts_with("warning[")
}

/// Return `true` for rustc source-gutter snippets (`12 | let s = "...";`) and caret
/// underline lines (`| ^^^ help: ...`) displayed inside an active `warning:` block.
/// Standalone lines like `| linker failed` do NOT match.
fn is_warning_source_snippet_line(trimmed: &str) -> bool {
    if let Some(rest) = trimmed.strip_prefix('|') {
        let r = rest.trim();
        return r.is_empty() || r.starts_with('^') || r.starts_with('-') || r.starts_with('~');
    }
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 {
        let after_digits = trimmed[digits..].trim_start();
        return after_digits.starts_with('|');
    }
    false
}

fn is_error_or_failure_header(trimmed: &str) -> bool {
    trimmed.starts_with("error[")
        || trimmed.starts_with("error:")
        || trimmed.starts_with("::error ")
        || trimmed.starts_with("fatal:")
        || trimmed.contains("panicked at")
        || trimmed.starts_with("FAIL [")
        || (trimmed.starts_with("test ") && trimmed.ends_with("FAILED"))
        || trimmed.starts_with("failures:")
        || trimmed.starts_with("test result: FAILED")
}

fn has_unresolved_failure_evidence(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("test result: ok.") || lower.contains("; 0 failed;") {
        return false;
    }
    lower.starts_with("error:")
        || lower.starts_with("fatal:")
        || lower.contains("linker `")
        || lower.contains("linker failed")
        || lower.contains("undefined reference to")
        || lower.contains("could not compile")
        || lower.contains("aborting due to")
        || lower.contains("exit status:")
        || lower.contains("exit code:")
        || lower.contains("sigsegv")
        || lower.contains("sigabrt")
        || lower.contains("segmentation fault")
        || lower.contains("assertion failed")
        || lower.contains("assertion `left == right` failed")
        || lower.contains("process didn't exit successfully")
}

fn parse_rustc_error_code(line: &str) -> Option<String> {
    let idx = line.find("error[E")?;
    let rest = &line[idx + 6..];
    let end = rest.find(']')?;
    let code = &rest[..end];
    if code.len() == 5 && code.starts_with('E') && code[1..].bytes().all(|b| b.is_ascii_digit()) {
        Some(code.to_owned())
    } else {
        None
    }
}

fn parse_win32_error_code(line: &str) -> Option<String> {
    let idx = line.find("ERROR_")?;
    let rest = &line[idx..];
    let len = rest
        .bytes()
        .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        .count();
    (len >= 8).then(|| rest[..len].to_owned())
}

fn parse_os_error_code(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find("os error ")?;
    let rest = &line[idx + 9..];
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    (digits_len > 0).then(|| format!("os error {}", &rest[..digits_len]))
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
    (path.contains('.') && !path.starts_with("http")).then_some((path, line_num))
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
    (saw_test_attr || name.starts_with("test_") || line.contains("test ")).then(|| name.to_owned())
}

fn short_test_name(raw: &str) -> String {
    raw.rsplit("::")
        .next()
        .unwrap_or(raw)
        .trim_matches(|c: char| matches!(c, '\'' | '"' | ',' | ')'))
        .to_owned()
}
