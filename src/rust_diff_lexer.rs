//! Stateful cross-line Rust code tokenizer for offline `pr.v1` unsafe/FFI detection.
//!
//! Tracks nested `/* /* */ */` block comments, `"..."`/`b"..."`/`c"..."` escaped strings,
//! `r#"..."#`/`br#"..."#` raw strings (including raw and escaped ABI literals like `extern r"C"`
//! and `extern "\x43"`), and char/byte literals across lines without scanning string or comment
//! contents as code.

use crate::rust_diff_tokens::{
    decode_rust_string_escape, is_ffi_abi, is_ffi_ident, is_ident_byte, is_ident_start,
    is_value_introducer_byte, is_value_introducer_ident, looks_like_in_hunk_string_opener,
    looks_like_string_closer_tail, match_char_or_byte_literal, match_prefixed_normal_string_open,
    match_raw_string_open,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitialLexState {
    Code,
    InNormalString,
    InRawString(usize),
    InBlockComment(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringKind {
    Normal,
    Raw(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct StringMode {
    kind: StringKind,
    capture_abi: bool,
    abi_from_added: bool,
    opened_closer_like: bool,
    skip_leading_ws: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevToken {
    None,
    Unsafe { from_added: bool },
    Extern { from_added: bool },
    ExternAbi { from_added: bool },
    AttrOpen { from_added: bool },
}

pub(crate) struct RustDiffLexer {
    block_comment_depth: usize,
    string_mode: Option<StringMode>,
    abi_buf: String,
    abi_undecodable: bool,
    prev: PrevToken,
    after_value_introducer: bool,
    speculative_string: bool,
    speculative_initial_open: bool,
    initial_close_looked_like_opener: bool,
}

impl RustDiffLexer {
    pub(crate) fn new() -> Self {
        Self::with_initial(InitialLexState::Code)
    }

    pub(crate) fn with_initial(state: InitialLexState) -> Self {
        let (block_comment_depth, string_mode, speculative_string) = match state {
            InitialLexState::Code => (0, None, false),
            InitialLexState::InNormalString => (
                0,
                Some(StringMode {
                    kind: StringKind::Normal,
                    capture_abi: false,
                    abi_from_added: false,
                    opened_closer_like: false,
                    skip_leading_ws: false,
                }),
                true,
            ),
            InitialLexState::InRawString(hashes) => (
                0,
                Some(StringMode {
                    kind: StringKind::Raw(hashes),
                    capture_abi: false,
                    abi_from_added: false,
                    opened_closer_like: false,
                    skip_leading_ws: false,
                }),
                true,
            ),
            InitialLexState::InBlockComment(depth) => (depth, None, false),
        };
        Self {
            block_comment_depth,
            string_mode,
            abi_buf: String::new(),
            abi_undecodable: false,
            prev: PrevToken::None,
            after_value_introducer: false,
            speculative_string,
            speculative_initial_open: speculative_string,
            initial_close_looked_like_opener: false,
        }
    }

    /// Return `true` only when a speculative pre-hunk string state exhibits inverted quote
    /// parity across an enclosed in-hunk string literal: its initial speculative close landed
    /// on an unmistakable in-hunk string opener (e.g. `let s = "`, `let r = r#"`) AND it ended
    /// inside an unclosed closer-like quote (e.g. `";`, `"#;`) not preceded by a value introducer.
    ///
    /// A real pre-hunk string close (e.g. `";\n+unsafe {}\n let s = ";`) is never discarded
    /// solely because a later string literal begins with punctuation (P1-2).
    pub(crate) fn ended_in_closer_like_string(&self) -> bool {
        self.speculative_string
            && self.initial_close_looked_like_opener
            && self.string_mode.is_some_and(|m| m.opened_closer_like)
    }

    /// Lex one source line, returning `true` if unsafe or FFI code was observed on this line.
    pub(crate) fn lex_line(&mut self, line: &str) -> bool {
        self.lex_line_with_flag(line, true)
    }

    /// Lex one source line to completion; when `record_unsafe` is `false` (unchanged diff
    /// context), state transitions are tracked without triggering on pre-existing unsafe code.
    pub(crate) fn lex_line_with_flag(&mut self, line: &str, record_unsafe: bool) -> bool {
        let b = line.as_bytes();
        let mut i = 0;
        let mut found = false;
        while i < b.len() {
            if let Some(mode) = self.string_mode {
                if self.advance_in_string(line, &mut i, mode, record_unsafe) {
                    found = true;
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
            if let Some(after_open) = self.try_open_string(line, b, i, record_unsafe) {
                i = after_open;
                continue;
            }
            if let Some(after_char) = match_char_or_byte_literal(b, i) {
                self.prev = PrevToken::None;
                self.after_value_introducer = false;
                i = after_char;
                continue;
            }
            if i + 1 < b.len() && b[i] == b'#' && b[i + 1] == b'[' {
                self.prev = PrevToken::AttrOpen {
                    from_added: record_unsafe,
                };
                self.after_value_introducer = false;
                i += 2;
                continue;
            }
            if b[i] == b'{' {
                if let PrevToken::Unsafe { from_added }
                | PrevToken::Extern { from_added }
                | PrevToken::ExternAbi { from_added } = self.prev
                    && (from_added || record_unsafe)
                {
                    found = true;
                }
                self.prev = PrevToken::None;
                self.after_value_introducer = true;
                i += 1;
                continue;
            }
            if is_ident_start(b[i]) {
                let start = i;
                i += 1;
                while i < b.len() && is_ident_byte(b[i]) {
                    i += 1;
                }
                if self.handle_ident(&line[start..i], record_unsafe) {
                    found = true;
                }
                continue;
            }
            self.prev = PrevToken::None;
            self.after_value_introducer = is_value_introducer_byte(b[i]);
            i += 1;
        }
        found
    }

    fn try_open_string(
        &mut self,
        line: &str,
        b: &[u8],
        i: usize,
        record_unsafe: bool,
    ) -> Option<usize> {
        if let Some((hashes, after_open)) = match_raw_string_open(b, i) {
            let (capture_abi, abi_from_added) = match self.prev {
                PrevToken::Extern { from_added } if b[i] == b'r' => {
                    (true, from_added || record_unsafe)
                }
                _ => (false, false),
            };
            self.prev = PrevToken::None;
            self.abi_buf.clear();
            self.abi_undecodable = false;
            self.string_mode = Some(StringMode {
                kind: StringKind::Raw(hashes),
                capture_abi,
                abi_from_added,
                opened_closer_like: false,
                skip_leading_ws: false,
            });
            return Some(after_open);
        }
        if let Some(after_open) = match_prefixed_normal_string_open(b, i) {
            self.prev = PrevToken::None;
            self.string_mode = Some(StringMode {
                kind: StringKind::Normal,
                capture_abi: false,
                abi_from_added: false,
                opened_closer_like: false,
                skip_leading_ws: false,
            });
            return Some(after_open);
        }
        if b[i] == b'"' {
            let (capture_abi, abi_from_added) = match self.prev {
                PrevToken::Extern { from_added } => (true, from_added || record_unsafe),
                _ => (false, false),
            };
            let opened_closer_like = self.speculative_string
                && !self.after_value_introducer
                && looks_like_string_closer_tail(&line[i + 1..]);
            self.prev = PrevToken::None;
            self.abi_buf.clear();
            self.abi_undecodable = false;
            self.string_mode = Some(StringMode {
                kind: StringKind::Normal,
                capture_abi,
                abi_from_added,
                opened_closer_like,
                skip_leading_ws: false,
            });
            return Some(i + 1);
        }
        None
    }

    fn advance_in_string(
        &mut self,
        line: &str,
        i: &mut usize,
        mut mode: StringMode,
        record_unsafe: bool,
    ) -> bool {
        let b = line.as_bytes();
        let effective_added = mode.abi_from_added || record_unsafe;
        if mode.skip_leading_ws {
            while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r') {
                *i += 1;
            }
            if *i < b.len() {
                mode.skip_leading_ws = false;
            }
        }
        while *i < b.len() {
            match mode.kind {
                StringKind::Normal => {
                    if b[*i] == b'\\' {
                        if *i + 1 == b.len() || (*i + 2 == b.len() && b[*i + 1] == b'\r') {
                            mode.skip_leading_ws = true;
                            *i = b.len();
                            break;
                        }
                        if let Some((decoded, next_i)) = decode_rust_string_escape(b, *i) {
                            if mode.capture_abi {
                                self.push_abi_char(decoded);
                            }
                            *i = next_i;
                        } else {
                            if mode.capture_abi {
                                self.abi_undecodable = true;
                            }
                            *i += 2;
                        }
                        continue;
                    }
                    if b[*i] == b'"' {
                        self.record_speculative_initial_close(line, *i);
                        *i += 1;
                        return self.close_string(mode.capture_abi, effective_added);
                    }
                }
                StringKind::Raw(hashes) => {
                    if b[*i] == b'"' {
                        let mut matched = 0;
                        while matched < hashes
                            && *i + 1 + matched < b.len()
                            && b[*i + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            self.record_speculative_initial_close(line, *i);
                            *i += 1 + hashes;
                            return self.close_string(mode.capture_abi, effective_added);
                        }
                    }
                }
            }
            if mode.capture_abi {
                if b[*i] < 0x80 {
                    self.push_abi_char(b[*i] as char);
                } else {
                    self.abi_undecodable = true;
                }
            }
            *i += 1;
        }
        if mode.capture_abi {
            if !mode.skip_leading_ws {
                self.push_abi_char('\n');
            }
            if effective_added {
                mode.abi_from_added = true;
            }
        }
        self.string_mode = Some(mode);
        false
    }

    fn record_speculative_initial_close(&mut self, line: &str, quote_pos: usize) {
        if self.speculative_initial_open {
            self.initial_close_looked_like_opener =
                looks_like_in_hunk_string_opener(line, quote_pos);
            self.speculative_initial_open = false;
        }
    }

    fn push_abi_char(&mut self, ch: char) {
        if self.abi_buf.len() + ch.len_utf8() <= 32 {
            self.abi_buf.push(ch);
        } else {
            self.abi_undecodable = true;
        }
    }

    fn close_string(&mut self, capture_abi: bool, effective_added: bool) -> bool {
        self.string_mode = None;
        self.after_value_introducer = false;
        if capture_abi && is_ffi_abi(&self.abi_buf, self.abi_undecodable) {
            if effective_added {
                return true;
            }
            // Retain unchanged `extern "ABI"` across whitespace/comments/lines so a following
            // added `fn` or `{` is still detected (P1-2 / P1-3).
            self.prev = PrevToken::ExternAbi { from_added: false };
        }
        false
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

    fn handle_ident(&mut self, ident: &str, record_unsafe: bool) -> bool {
        self.after_value_introducer = is_value_introducer_ident(ident);
        if let PrevToken::Unsafe { from_added } = self.prev
            && matches!(ident, "fn" | "impl" | "trait" | "extern")
        {
            self.prev = if ident == "extern" {
                PrevToken::Extern {
                    from_added: from_added || record_unsafe,
                }
            } else {
                PrevToken::None
            };
            return from_added || record_unsafe;
        }
        if let PrevToken::Extern { from_added } | PrevToken::ExternAbi { from_added } = self.prev
            && ident == "fn"
        {
            self.prev = PrevToken::None;
            return from_added || record_unsafe;
        }
        if let PrevToken::AttrOpen { from_added } = self.prev
            && ident == "link"
        {
            self.prev = PrevToken::None;
            return from_added || record_unsafe;
        }
        if is_ffi_ident(ident) {
            self.prev = PrevToken::None;
            return record_unsafe;
        }
        self.prev = match ident {
            "unsafe" => PrevToken::Unsafe {
                from_added: record_unsafe,
            },
            "extern" => PrevToken::Extern {
                from_added: record_unsafe,
            },
            _ => PrevToken::None,
        };
        false
    }
}
