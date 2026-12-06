//! Deterministic zero-egress Rust extractor for `pr.v1` diffs and PR summaries.
//!
//! Uses a stateful cross-line Rust code tokenizer for `uses_unsafe_ffi` (P1-3):
//! - Tracks persistent nested `/* /* */ */` block comments, `"..."` / `b"..."` / `c"..."`
//!   escaped strings, `r#"..."#` / `br#"..."#` raw strings, and char/byte literals across
//!   lines within each diff hunk.
//! - Emits only real code tokens (never scanning string or comment contents as code),
//!   detecting `unsafe\n{`, `unsafe /* comment */ fn`, `unsafe\nimpl`, `unsafe\ntrait`,
//!   `unsafe\nextern`, `extern "C"`, and FFI symbols without false positives on strings
//!   or identifiers like `my_unsafe_fn`.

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringMode {
    Normal { capture_abi: bool },
    Raw(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevToken {
    None,
    Unsafe,
    Extern,
    AttrOpen,
}

struct RustDiffLexer {
    block_comment_depth: usize,
    string_mode: Option<StringMode>,
    abi_buf: String,
    prev: PrevToken,
}

impl RustDiffLexer {
    fn new() -> Self {
        Self {
            block_comment_depth: 0,
            string_mode: None,
            abi_buf: String::new(),
            prev: PrevToken::None,
        }
    }

    fn reset(&mut self) {
        self.block_comment_depth = 0;
        self.string_mode = None;
        self.abi_buf.clear();
        self.prev = PrevToken::None;
    }

    /// Lex one source line, returning `true` as soon as unsafe or FFI code is observed.
    fn lex_line(&mut self, line: &str) -> bool {
        let b = line.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if let Some(mode) = self.string_mode {
                if self.advance_in_string(b, &mut i, mode) {
                    return true;
                }
                continue;
            }
            if self.block_comment_depth > 0 {
                self.advance_in_block_comment(b, &mut i);
                continue;
            }
            if b[i].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
                break;
            }
            if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
                self.block_comment_depth = 1;
                i += 2;
                continue;
            }
            if let Some((hashes, after_open)) = match_raw_string_open(b, i) {
                self.prev = PrevToken::None;
                self.string_mode = Some(StringMode::Raw(hashes));
                i = after_open;
                continue;
            }
            if let Some(after_open) = match_prefixed_normal_string_open(b, i) {
                self.prev = PrevToken::None;
                self.string_mode = Some(StringMode::Normal { capture_abi: false });
                i = after_open;
                continue;
            }
            if b[i] == b'"' {
                let capture_abi = self.prev == PrevToken::Extern;
                self.prev = PrevToken::None;
                self.abi_buf.clear();
                self.string_mode = Some(StringMode::Normal { capture_abi });
                i += 1;
                continue;
            }
            if let Some(after_char) = match_char_or_byte_literal(b, i) {
                self.prev = PrevToken::None;
                i = after_char;
                continue;
            }
            if i + 1 < b.len() && b[i] == b'#' && b[i + 1] == b'[' {
                self.prev = PrevToken::AttrOpen;
                i += 2;
                continue;
            }
            if b[i] == b'{' {
                if matches!(self.prev, PrevToken::Unsafe | PrevToken::Extern) {
                    return true;
                }
                self.prev = PrevToken::None;
                i += 1;
                continue;
            }
            if is_ident_start(b[i]) {
                let start = i;
                i += 1;
                while i < b.len() && is_ident_byte(b[i]) {
                    i += 1;
                }
                if self.handle_ident(&line[start..i]) {
                    return true;
                }
                continue;
            }
            self.prev = PrevToken::None;
            i += 1;
        }
        false
    }

    fn advance_in_string(&mut self, b: &[u8], i: &mut usize, mode: StringMode) -> bool {
        match mode {
            StringMode::Normal { capture_abi } => {
                while *i < b.len() {
                    if b[*i] == b'\\' && *i + 1 < b.len() {
                        *i += 2;
                        continue;
                    }
                    if b[*i] == b'"' {
                        *i += 1;
                        self.string_mode = None;
                        if capture_abi && is_ffi_abi(&self.abi_buf) {
                            return true;
                        }
                        return false;
                    }
                    if capture_abi && self.abi_buf.len() < 32 {
                        self.abi_buf.push(b[*i] as char);
                    }
                    *i += 1;
                }
                false
            }
            StringMode::Raw(hashes) => {
                while *i < b.len() {
                    if b[*i] == b'"' {
                        let mut matched = 0;
                        while matched < hashes
                            && *i + 1 + matched < b.len()
                            && b[*i + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            *i += 1 + hashes;
                            self.string_mode = None;
                            return false;
                        }
                    }
                    *i += 1;
                }
                false
            }
        }
    }

    fn advance_in_block_comment(&mut self, b: &[u8], i: &mut usize) {
        while *i < b.len() && self.block_comment_depth > 0 {
            if *i + 1 < b.len() && b[*i] == b'/' && b[*i + 1] == b'*' {
                self.block_comment_depth += 1;
                *i += 2;
            } else if *i + 1 < b.len() && b[*i] == b'*' && b[*i + 1] == b'/' {
                self.block_comment_depth -= 1;
                *i += 2;
            } else {
                *i += 1;
            }
        }
    }

    fn handle_ident(&mut self, ident: &str) -> bool {
        if self.prev == PrevToken::Unsafe && matches!(ident, "fn" | "impl" | "trait" | "extern") {
            return true;
        }
        if self.prev == PrevToken::AttrOpen && ident == "link" {
            return true;
        }
        if is_ffi_ident(ident) {
            return true;
        }
        self.prev = match ident {
            "unsafe" => PrevToken::Unsafe,
            "extern" => PrevToken::Extern,
            _ => PrevToken::None,
        };
        false
    }
}

fn match_raw_string_open(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let prefix_len = if b[i] == b'r' {
        1
    } else if i + 1 < b.len() && matches!(b[i], b'b' | b'c') && b[i + 1] == b'r' {
        2
    } else {
        return None;
    };
    if i > 0 && is_ident_byte(b[i - 1]) {
        return None;
    }
    let mut j = i + prefix_len;
    let mut hashes = 0usize;
    while j < b.len() && b[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    (j < b.len() && b[j] == b'"').then_some((hashes, j + 1))
}

fn match_prefixed_normal_string_open(b: &[u8], i: usize) -> Option<usize> {
    if i + 1 < b.len()
        && matches!(b[i], b'b' | b'c')
        && b[i + 1] == b'"'
        && (i == 0 || !is_ident_byte(b[i - 1]))
    {
        return Some(i + 2);
    }
    None
}

fn match_char_or_byte_literal(b: &[u8], i: usize) -> Option<usize> {
    let quote_pos = if b[i] == b'\'' {
        i
    } else if i + 1 < b.len()
        && b[i] == b'b'
        && b[i + 1] == b'\''
        && (i == 0 || !is_ident_byte(b[i - 1]))
    {
        i + 1
    } else {
        return None;
    };
    if quote_pos + 2 < b.len() && b[quote_pos + 1] != b'\\' && b[quote_pos + 2] == b'\'' {
        return Some(quote_pos + 3);
    }
    if quote_pos + 3 < b.len() && b[quote_pos + 1] == b'\\' {
        // Handle `'\''`, `'\n'`, `'\x7f'`, `'\u{1234}'`
        let mut j = quote_pos + 2;
        while j < b.len() && j <= quote_pos + 12 {
            if b[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
    }
    None
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_ffi_abi(abi: &str) -> bool {
    let lower = abi.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "c" | "c-unwind" | "system" | "system-unwind" | "stdcall" | "win64" | "sysv64"
    )
}

fn is_ffi_ident(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "windows_sys"
            | "winapi"
            | "libc"
            | "win32"
            | "filerenameinfoex"
            | "setfileinformationbyhandle"
            | "createfilew"
    )
}

fn detect_unsafe_ffi(text: &str) -> bool {
    let mut lexer = RustDiffLexer::new();
    for raw_line in text.lines() {
        if raw_line.starts_with("diff --git ")
            || raw_line.starts_with("+++ ")
            || raw_line.starts_with("--- ")
            || raw_line.starts_with("@@ ")
        {
            lexer.reset();
            continue;
        }
        // Skip deleted diff lines (keeping bulleted summary lines like `- Updated ...`).
        if raw_line.starts_with('-') && !raw_line.starts_with("- ") {
            continue;
        }
        let code_line = raw_line.strip_prefix('+').unwrap_or(raw_line);
        if lexer.lex_line(code_line) {
            return true;
        }
        let lower = code_line.to_ascii_lowercase();
        if lower.contains("unsafe ffi")
            && !lower.contains("no unsafe")
            && !lower.contains("zero unsafe")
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
