//! Stateful cross-line Rust code tokenizer for offline `pr.v1` unsafe/FFI detection.
//!
//! Tracks nested `/* /* */ */` block comments, `"..."`/`b"..."`/`c"..."` escaped strings,
//! `r#"..."#`/`br#"..."#` raw strings (including raw and escaped ABI literals like `extern r"C"`
//! and `extern "\x43"`), and char/byte literals across lines without scanning string or comment
//! contents as code.

use crate::rust_diff_tokens::{
    advance_block_comment, decode_rust_string_escape, is_ffi_abi, is_ffi_ident, is_ident_byte,
    is_ident_start, is_line_continuation_backslash, is_post_string_delimiter_byte,
    is_post_string_keyword, is_value_introducer_byte, is_value_introducer_ident,
    looks_like_in_hunk_string_opener, looks_like_string_closer_tail, match_char_or_byte_literal,
    match_prefixed_normal_string_open, match_raw_string_close, match_raw_string_open,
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

impl StringMode {
    fn plain(kind: StringKind) -> Self {
        Self {
            kind,
            capture_abi: false,
            abi_from_added: false,
            opened_closer_like: false,
            skip_leading_ws: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevToken {
    None,
    Unsafe { from_added: bool },
    Extern { from_added: bool },
    ExternAbi { from_added: bool, is_ffi: bool },
    AttrOpen { from_added: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpeculativeCloseState {
    Inactive,
    AwaitingClose,
    ClosedLikeOpenerAwaitingToken,
    LikelyInvertedParity,
    ValidPreHunkClose,
}

pub(crate) struct RustDiffLexer {
    block_comment_depth: usize,
    extern_block_brace_depth: usize,
    string_mode: Option<StringMode>,
    abi_buf: String,
    abi_undecodable: bool,
    prev: PrevToken,
    after_value_introducer: bool,
    spec_state: SpeculativeCloseState,
}

impl RustDiffLexer {
    pub(crate) fn new() -> Self {
        Self::with_initial(InitialLexState::Code)
    }

    pub(crate) fn with_initial(state: InitialLexState) -> Self {
        let (block_comment_depth, string_mode, spec_state) = match state {
            InitialLexState::Code => (0, None, SpeculativeCloseState::Inactive),
            InitialLexState::InNormalString => (
                0,
                Some(StringMode::plain(StringKind::Normal)),
                SpeculativeCloseState::AwaitingClose,
            ),
            InitialLexState::InRawString(hashes) => (
                0,
                Some(StringMode::plain(StringKind::Raw(hashes))),
                SpeculativeCloseState::AwaitingClose,
            ),
            InitialLexState::InBlockComment(depth) => {
                (depth, None, SpeculativeCloseState::Inactive)
            }
        };
        Self {
            block_comment_depth,
            extern_block_brace_depth: 0,
            string_mode,
            abi_buf: String::new(),
            abi_undecodable: false,
            prev: PrevToken::None,
            after_value_introducer: false,
            spec_state,
        }
    }

    pub(crate) fn in_extern_block(&self) -> bool {
        self.extern_block_brace_depth > 0
    }

    /// Return `true` only when a speculative pre-hunk string state exhibits inverted quote
    /// parity across an enclosed in-hunk string literal: its initial speculative close landed
    /// on an unmistakable in-hunk string opener (e.g. `let s = "`, `let r = r#"`), the first
    /// real token after that close was NOT a valid post-string delimiter/operator (e.g. `;`,
    /// `)`, `,`, `}`, `.`, `=>`, `as`, `if`), AND it ended inside an unclosed closer-like quote
    /// (e.g. `";`, `"#;`) not preceded by a value introducer.
    pub(crate) fn ended_in_closer_like_string(&self) -> bool {
        self.spec_state == SpeculativeCloseState::LikelyInvertedParity
            && self.string_mode.is_some_and(|m| m.opened_closer_like)
    }

    fn note_code_token(&mut self, valid_after_string: bool, record_unsafe: bool) -> bool {
        if self.spec_state == SpeculativeCloseState::ClosedLikeOpenerAwaitingToken {
            self.spec_state = if valid_after_string {
                SpeculativeCloseState::ValidPreHunkClose
            } else {
                SpeculativeCloseState::LikelyInvertedParity
            };
        }
        record_unsafe && self.extern_block_brace_depth > 0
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
                found |= self.advance_in_string(line, &mut i, mode, record_unsafe);
                continue;
            }
            if self.block_comment_depth > 0 {
                advance_block_comment(b, &mut i, &mut self.block_comment_depth);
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
                found |= self.note_code_token(false, record_unsafe);
                i = after_open;
                continue;
            }
            if let Some(after_char) = match_char_or_byte_literal(b, i) {
                found |= self.note_code_token(false, record_unsafe);
                self.prev = PrevToken::None;
                self.after_value_introducer = false;
                i = after_char;
                continue;
            }
            if i + 1 < b.len() && b[i] == b'#' && b[i + 1] == b'[' {
                found |= self.note_code_token(false, record_unsafe);
                self.prev = PrevToken::AttrOpen {
                    from_added: record_unsafe,
                };
                self.after_value_introducer = false;
                i += 2;
                continue;
            }
            if b[i] == b'{' {
                found |= self.handle_open_brace(record_unsafe);
                i += 1;
                continue;
            }
            if b[i] == b'}' {
                self.extern_block_brace_depth = self.extern_block_brace_depth.saturating_sub(1);
                found |= self.note_code_token(true, record_unsafe);
                self.prev = PrevToken::None;
                self.after_value_introducer = false;
                i += 1;
                continue;
            }
            if is_ident_start(b[i]) {
                let start = i;
                i += 1;
                while i < b.len() && is_ident_byte(b[i]) {
                    i += 1;
                }
                let ident = &line[start..i];
                found |= self.note_code_token(is_post_string_keyword(ident), record_unsafe);
                found |= self.handle_ident(ident, record_unsafe);
                continue;
            }
            found |= self.note_code_token(is_post_string_delimiter_byte(b[i]), record_unsafe);
            self.prev = PrevToken::None;
            self.after_value_introducer = is_value_introducer_byte(b[i]);
            i += 1;
        }
        found
    }

    fn handle_open_brace(&mut self, record_unsafe: bool) -> bool {
        let mut found = self.note_code_token(false, record_unsafe);
        if self.extern_block_brace_depth > 0 {
            self.extern_block_brace_depth = self.extern_block_brace_depth.saturating_add(1);
        } else {
            match self.prev {
                PrevToken::Extern { from_added } | PrevToken::ExternAbi { from_added, .. } => {
                    self.extern_block_brace_depth = 1;
                    found |= from_added || record_unsafe;
                }
                PrevToken::Unsafe { from_added } => found |= from_added || record_unsafe,
                PrevToken::None | PrevToken::AttrOpen { .. } => {}
            }
        }
        self.prev = PrevToken::None;
        self.after_value_introducer = true;
        found
    }

    fn enter_string(
        &mut self,
        kind: StringKind,
        allow_abi: bool,
        opened_closer_like: bool,
        record_unsafe: bool,
    ) {
        let (capture_abi, abi_from_added) = match self.prev {
            PrevToken::Extern { from_added } if allow_abi => (true, from_added || record_unsafe),
            _ => (false, false),
        };
        self.prev = PrevToken::None;
        self.abi_buf.clear();
        self.abi_undecodable = false;
        self.string_mode = Some(StringMode {
            kind,
            capture_abi,
            abi_from_added,
            opened_closer_like,
            skip_leading_ws: false,
        });
    }

    fn try_open_string(
        &mut self,
        line: &str,
        b: &[u8],
        i: usize,
        record_unsafe: bool,
    ) -> Option<usize> {
        if let Some((hashes, after_open)) = match_raw_string_open(b, i) {
            self.enter_string(StringKind::Raw(hashes), b[i] == b'r', false, record_unsafe);
            return Some(after_open);
        }
        if let Some(after_open) = match_prefixed_normal_string_open(b, i) {
            self.prev = PrevToken::None;
            self.string_mode = Some(StringMode::plain(StringKind::Normal));
            return Some(after_open);
        }
        if b[i] == b'"' {
            let closer_like = self.spec_state != SpeculativeCloseState::Inactive
                && !self.after_value_introducer
                && looks_like_string_closer_tail(&line[i + 1..]);
            self.enter_string(StringKind::Normal, true, closer_like, record_unsafe);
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
                StringKind::Normal if b[*i] == b'\\' => {
                    if is_line_continuation_backslash(b, *i) {
                        mode.skip_leading_ws = true;
                        *i = b.len();
                        break;
                    }
                    match decode_rust_string_escape(b, *i) {
                        Some((decoded, next_i)) => {
                            if mode.capture_abi {
                                self.push_abi_char(decoded);
                            }
                            *i = next_i;
                        }
                        None => {
                            self.abi_undecodable |= mode.capture_abi;
                            *i += 2;
                        }
                    }
                    continue;
                }
                StringKind::Normal if b[*i] == b'"' => {
                    self.record_speculative_initial_close(line, *i);
                    *i += 1;
                    return self.close_string(mode.capture_abi, effective_added);
                }
                StringKind::Raw(hashes) => {
                    if let Some(after) = match_raw_string_close(b, *i, hashes) {
                        self.record_speculative_initial_close(line, *i);
                        *i = after;
                        return self.close_string(mode.capture_abi, effective_added);
                    }
                }
                StringKind::Normal => {}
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
        if self.spec_state == SpeculativeCloseState::AwaitingClose {
            self.spec_state = if looks_like_in_hunk_string_opener(line, quote_pos) {
                SpeculativeCloseState::ClosedLikeOpenerAwaitingToken
            } else {
                SpeculativeCloseState::ValidPreHunkClose
            };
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
        if capture_abi {
            let is_ffi = is_ffi_abi(&self.abi_buf, self.abi_undecodable);
            if is_ffi && effective_added {
                return true;
            }
            // Retain `extern "ABI"` across whitespace/comments/lines so a following
            // added `fn` (when FFI) or `{` (any foreign block) is still detected.
            self.prev = PrevToken::ExternAbi {
                from_added: effective_added,
                is_ffi,
            };
        }
        false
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
        if let PrevToken::Extern { from_added }
        | PrevToken::ExternAbi {
            from_added,
            is_ffi: true,
        } = self.prev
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
