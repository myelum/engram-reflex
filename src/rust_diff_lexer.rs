//! Stateful cross-line Rust code tokenizer for offline `pr.v1` unsafe/FFI detection.
//!
//! Tracks nested `/* /* */ */` block comments, `"..."`/`b"..."`/`c"..."` escaped strings,
//! `r#"..."#`/`br#"..."#` raw strings (including raw ABI literals like `extern r"C"`), and
//! char/byte literals across lines without scanning string or comment contents as code.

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
    prev: PrevToken,
    speculative_string: bool,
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
                }),
                true,
            ),
            InitialLexState::InBlockComment(depth) => (depth, None, false),
        };
        Self {
            block_comment_depth,
            string_mode,
            abi_buf: String::new(),
            prev: PrevToken::None,
            speculative_string,
        }
    }

    /// Return `true` when a speculative pre-hunk string state ended inside an unclosed
    /// string opened on a closing-quote pattern (e.g. `";`, `"#;`, `")`), indicating inverted
    /// quote parity across a complete string literal.
    pub(crate) fn ended_in_closer_like_string(&self) -> bool {
        self.speculative_string && self.string_mode.is_some_and(|m| m.opened_closer_like)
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
                if self.advance_in_string(b, &mut i, mode, record_unsafe) {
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
                i = after_char;
                continue;
            }
            if i + 1 < b.len() && b[i] == b'#' && b[i + 1] == b'[' {
                self.prev = PrevToken::AttrOpen {
                    from_added: record_unsafe,
                };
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
            self.string_mode = Some(StringMode {
                kind: StringKind::Raw(hashes),
                capture_abi,
                abi_from_added,
                opened_closer_like: false,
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
            });
            return Some(after_open);
        }
        if b[i] == b'"' {
            let (capture_abi, abi_from_added) = match self.prev {
                PrevToken::Extern { from_added } => (true, from_added || record_unsafe),
                _ => (false, false),
            };
            let opened_closer_like =
                self.speculative_string && looks_like_string_closer_tail(&line[i + 1..]);
            self.prev = PrevToken::None;
            self.abi_buf.clear();
            self.string_mode = Some(StringMode {
                kind: StringKind::Normal,
                capture_abi,
                abi_from_added,
                opened_closer_like,
            });
            return Some(i + 1);
        }
        None
    }

    fn advance_in_string(
        &mut self,
        b: &[u8],
        i: &mut usize,
        mut mode: StringMode,
        record_unsafe: bool,
    ) -> bool {
        let effective_added = mode.abi_from_added || record_unsafe;
        while *i < b.len() {
            match mode.kind {
                StringKind::Normal => {
                    if b[*i] == b'\\' && *i + 1 < b.len() {
                        *i += 2;
                        continue;
                    }
                    if b[*i] == b'"' {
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
                            *i += 1 + hashes;
                            return self.close_string(mode.capture_abi, effective_added);
                        }
                    }
                }
            }
            if mode.capture_abi && self.abi_buf.len() < 32 {
                self.abi_buf.push(b[*i] as char);
            }
            *i += 1;
        }
        if mode.capture_abi && effective_added && !mode.abi_from_added {
            mode.abi_from_added = true;
            self.string_mode = Some(mode);
        }
        false
    }

    fn close_string(&mut self, capture_abi: bool, effective_added: bool) -> bool {
        self.string_mode = None;
        if capture_abi && is_ffi_abi(&self.abi_buf) {
            if effective_added {
                return true;
            }
            // Retain unchanged `extern "ABI"` across whitespace/comments/lines so a following
            // added `fn` or `{` is still detected (P1-2).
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

fn looks_like_string_closer_tail(after: &str) -> bool {
    let bytes = after.as_bytes();
    let mut j = 0;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if j == bytes.len() {
        return hashes > 0;
    }
    if j + 1 < bytes.len() && bytes[j] == b'/' && bytes[j + 1] == b'/' {
        return hashes > 0;
    }
    matches!(bytes[j], b';' | b',' | b')' | b']' | b'}')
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
