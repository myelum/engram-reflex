//! Stateful cross-line Rust code tokenizer for offline `pr.v1` unsafe/FFI detection.
//!
//! Tracks nested `/* /* */ */` block comments, `"..."`/`b"..."`/`c"..."` escaped strings,
//! `r#"..."#`/`br#"..."#` raw strings (including raw and escaped ABI literals like `extern r"C"`
//! and `extern "\x43"`), char/byte literals, explicit `extern` blocks, and foreign-item
//! declarations across lines without scanning string or comment contents as code.

use crate::rust_diff_string::{StringCloseResult, StringKind, StringMode, StringScanner};
use crate::rust_diff_tokens::{
    advance_block_comment, is_ffi_attr, is_ffi_ident, is_post_string_delimiter_byte,
    is_post_string_keyword, is_rust_whitespace, is_value_introducer_byte,
    is_value_introducer_ident, looks_like_in_hunk_string_opener, match_char_or_byte_literal,
    scan_ident_end,
};
use crate::rust_foreign_block::ForeignBlockTracker;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitialLexState {
    Code,
    InNormalString,
    InRawString(usize),
    InBlockComment(usize),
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
    strings: StringScanner,
    prev: PrevToken,
    after_value_introducer: bool,
    spec_state: SpeculativeCloseState,
    foreign: ForeignBlockTracker,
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
        Self::build(
            block_comment_depth,
            string_mode,
            spec_state,
            ForeignBlockTracker::new_unambiguous(),
        )
    }

    pub(crate) fn with_speculative_extern(
        block_comment_depth: usize,
        mid_fn_parens: usize,
        mid_return: bool,
    ) -> Self {
        Self::build(
            block_comment_depth,
            None,
            SpeculativeCloseState::Inactive,
            ForeignBlockTracker::new_speculative_extern(mid_fn_parens, mid_return),
        )
    }

    fn build(
        block_comment_depth: usize,
        string_mode: Option<StringMode>,
        spec_state: SpeculativeCloseState,
        foreign: ForeignBlockTracker,
    ) -> Self {
        Self {
            block_comment_depth,
            extern_block_brace_depth: 0,
            strings: StringScanner::new(string_mode),
            prev: PrevToken::None,
            after_value_introducer: false,
            spec_state,
            foreign,
        }
    }

    pub(crate) fn in_extern_block(&self) -> bool {
        self.extern_block_brace_depth > 0
    }

    pub(crate) fn speculative_extern_found(&self) -> bool {
        self.foreign.speculative_extern_found()
    }

    /// Return `true` only when a speculative pre-hunk string state exhibits inverted quote
    /// parity across an enclosed in-hunk string literal: its initial speculative close landed
    /// on an unmistakable in-hunk string opener (e.g. `let s = "`, `let r = r#"`), the first
    /// real token after that close was NOT a valid post-string delimiter/operator/keyword,
    /// AND it ended inside an unclosed closer-like quote (e.g. `";`, `"#;`) not preceded by
    /// a value introducer.
    pub(crate) fn ended_in_closer_like_string(&self) -> bool {
        self.spec_state == SpeculativeCloseState::LikelyInvertedParity
            && self.strings.opened_closer_like()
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
            if self.strings.is_in_string() {
                found |= self.advance_in_string(line, &mut i, record_unsafe);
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
            if b[i] >= 0x80
                && let Some(ch) = line[i..].chars().next()
                && is_rust_whitespace(ch)
            {
                i += ch.len_utf8();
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
            if let Some(after_open) = self.try_open_string(line, i, record_unsafe) {
                found |= self.note_code_token(false, record_unsafe);
                self.foreign.on_literal(record_unsafe);
                i = after_open;
                continue;
            }
            if let Some(after_char) = match_char_or_byte_literal(line, i) {
                found |= self.note_code_token(false, record_unsafe);
                self.foreign.on_literal(record_unsafe);
                self.prev = PrevToken::None;
                self.after_value_introducer = false;
                i = after_char;
                continue;
            }
            if let Some((next_i, hit)) = self.try_multi_byte_punct(b, i, record_unsafe) {
                found |= hit;
                i = next_i;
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
                found |= self.foreign.on_punct(b'}', record_unsafe);
                self.prev = PrevToken::None;
                self.after_value_introducer = false;
                i += 1;
                continue;
            }
            if let Some((next_i, hit)) = self.try_lex_ident(line, i, record_unsafe) {
                found |= hit;
                i = next_i;
                continue;
            }
            if b[i] >= 0x80 {
                if let Some(ch) = line[i..].chars().next() {
                    if !ch.is_whitespace() {
                        found |= self.note_code_token(false, record_unsafe);
                        found |= self.foreign.on_punct(b[i], record_unsafe);
                        self.prev = PrevToken::None;
                        self.after_value_introducer = false;
                    }
                    i += ch.len_utf8();
                    continue;
                }
                break;
            }
            found |= self.note_code_token(is_post_string_delimiter_byte(b[i]), record_unsafe);
            found |= self.foreign.on_punct(b[i], record_unsafe);
            self.prev = PrevToken::None;
            self.after_value_introducer = is_value_introducer_byte(b[i]);
            i += 1;
        }
        found
    }

    fn try_lex_ident(
        &mut self,
        line: &str,
        i: usize,
        record_unsafe: bool,
    ) -> Option<(usize, bool)> {
        let b = line.as_bytes();
        let after_apos = i > 0 && b[i - 1] == b'\'';
        let (ident, end, is_raw) = if b[i] == b'r'
            && i + 2 < b.len()
            && b[i + 1] == b'#'
            && let Some(end) = scan_ident_end(line, i + 2)
        {
            (&line[i + 2..end], end, true)
        } else {
            let end = scan_ident_end(line, i)?;
            (&line[i..end], end, false)
        };
        let hit = self.note_code_token(
            !after_apos && !is_raw && is_post_string_keyword(ident),
            record_unsafe,
        ) | self
            .foreign
            .on_ident(ident, after_apos, is_raw, record_unsafe)
            | self.handle_ident(ident, after_apos, is_raw, record_unsafe);
        Some((end, hit))
    }

    fn try_multi_byte_punct(
        &mut self,
        b: &[u8],
        i: usize,
        record_unsafe: bool,
    ) -> Option<(usize, bool)> {
        if i + 1 < b.len() && b[i] == b'#' && b[i + 1] == b'[' {
            let hit = self.note_code_token(false, record_unsafe);
            self.foreign.on_attr_open(false, record_unsafe);
            self.prev = PrevToken::AttrOpen {
                from_added: record_unsafe,
            };
            self.after_value_introducer = false;
            return Some((i + 2, hit));
        }
        if i + 2 < b.len() && b[i] == b'#' && b[i + 1] == b'!' && b[i + 2] == b'[' {
            let hit = self.note_code_token(false, record_unsafe);
            self.foreign.on_attr_open(true, record_unsafe);
            self.prev = PrevToken::None;
            self.after_value_introducer = false;
            return Some((i + 3, hit));
        }
        if i + 2 < b.len() && b[i] == b'.' && b[i + 1] == b'.' && b[i + 2] == b'.' {
            let hit =
                self.note_code_token(true, record_unsafe) | self.foreign.on_ellipsis(record_unsafe);
            self.prev = PrevToken::None;
            self.after_value_introducer = false;
            return Some((i + 3, hit));
        }
        if i + 1 < b.len() && matches!(b[i], b'-' | b'=') && b[i + 1] == b'>' {
            let hit =
                self.note_code_token(true, record_unsafe) | self.foreign.on_arrow(record_unsafe);
            self.prev = PrevToken::None;
            self.after_value_introducer = true;
            return Some((i + 2, hit));
        }
        None
    }

    fn try_open_string(&mut self, line: &str, i: usize, record_unsafe: bool) -> Option<usize> {
        let extern_from_added = match self.prev {
            PrevToken::Extern { from_added } => Some(from_added),
            _ => None,
        };
        let allow_closer_like =
            self.spec_state != SpeculativeCloseState::Inactive && !self.after_value_introducer;
        let after_open =
            self.strings
                .try_open(line, i, extern_from_added, allow_closer_like, record_unsafe)?;
        self.prev = PrevToken::None;
        Some(after_open)
    }

    fn advance_in_string(&mut self, line: &str, i: &mut usize, record_unsafe: bool) -> bool {
        let StringCloseResult::Closed { quote_pos, abi } =
            self.strings.advance(line, i, record_unsafe)
        else {
            return false;
        };
        if self.spec_state == SpeculativeCloseState::AwaitingClose {
            self.spec_state = if looks_like_in_hunk_string_opener(line, quote_pos) {
                SpeculativeCloseState::ClosedLikeOpenerAwaitingToken
            } else {
                SpeculativeCloseState::ValidPreHunkClose
            };
        }
        self.after_value_introducer = false;
        if let Some(abi) = abi {
            if abi.is_ffi && abi.effective_added {
                return true;
            }
            self.prev = PrevToken::ExternAbi {
                from_added: abi.effective_added,
                is_ffi: abi.is_ffi,
            };
        }
        false
    }

    fn handle_open_brace(&mut self, record_unsafe: bool) -> bool {
        let mut found = self.note_code_token(true, record_unsafe);
        found |= self.foreign.on_punct(b'{', record_unsafe);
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

    fn handle_ident(
        &mut self,
        ident: &str,
        after_apos: bool,
        is_raw: bool,
        record_unsafe: bool,
    ) -> bool {
        if after_apos {
            self.prev = PrevToken::None;
            self.after_value_introducer = false;
            return false;
        }
        self.after_value_introducer = !is_raw && is_value_introducer_ident(ident);
        if !is_raw
            && let PrevToken::Unsafe { from_added } = self.prev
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
        if !is_raw
            && let PrevToken::Extern { from_added }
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
            && is_ffi_attr(ident)
            && (!is_raw || ident != "unsafe")
        {
            self.prev = PrevToken::None;
            return from_added || record_unsafe;
        }
        if is_ffi_ident(ident) {
            self.prev = PrevToken::None;
            return record_unsafe;
        }
        self.prev = if is_raw {
            PrevToken::None
        } else {
            match ident {
                "unsafe" => PrevToken::Unsafe {
                    from_added: record_unsafe,
                },
                "extern" => PrevToken::Extern {
                    from_added: record_unsafe,
                },
                _ => PrevToken::None,
            }
        };
        false
    }
}
