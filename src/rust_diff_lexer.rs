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
enum StringMode {
    Normal { capture_abi: bool },
    Raw { hashes: usize, capture_abi: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PostCloseCheck {
    None,
    WaitingForInitialClose,
    ExpectValidNextToken,
    Verified,
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevToken {
    None,
    Unsafe,
    Extern,
    AttrOpen,
}

pub(crate) struct RustDiffLexer {
    block_comment_depth: usize,
    string_mode: Option<StringMode>,
    abi_buf: String,
    prev: PrevToken,
    post_close_check: PostCloseCheck,
}

impl RustDiffLexer {
    pub(crate) fn new() -> Self {
        Self::with_initial(InitialLexState::Code)
    }

    pub(crate) fn with_initial(state: InitialLexState) -> Self {
        let (block_comment_depth, string_mode, post_close_check) = match state {
            InitialLexState::Code => (0, None, PostCloseCheck::None),
            InitialLexState::InNormalString => (
                0,
                Some(StringMode::Normal { capture_abi: false }),
                PostCloseCheck::WaitingForInitialClose,
            ),
            InitialLexState::InRawString(hashes) => (
                0,
                Some(StringMode::Raw {
                    hashes,
                    capture_abi: false,
                }),
                PostCloseCheck::WaitingForInitialClose,
            ),
            InitialLexState::InBlockComment(depth) => (depth, None, PostCloseCheck::None),
        };
        Self {
            block_comment_depth,
            string_mode,
            abi_buf: String::new(),
            prev: PrevToken::None,
            post_close_check,
        }
    }

    pub(crate) fn is_invalid(&self) -> bool {
        self.post_close_check == PostCloseCheck::Invalid
    }

    /// Lex one source line, returning `true` as soon as unsafe or FFI code is observed.
    pub(crate) fn lex_line(&mut self, line: &str) -> bool {
        self.lex_line_with_flag(line, true)
    }

    /// Lex one source line; when `record_unsafe` is `false` (e.g. unchanged diff context),
    /// state transitions are tracked without triggering on pre-existing unsafe code.
    pub(crate) fn lex_line_with_flag(&mut self, line: &str, record_unsafe: bool) -> bool {
        if self.post_close_check == PostCloseCheck::Invalid {
            return false;
        }
        let b = line.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if let Some(mode) = self.string_mode {
                if self.advance_in_string(b, &mut i, mode, record_unsafe) {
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
            if self.post_close_check == PostCloseCheck::ExpectValidNextToken
                && !self.validate_post_string_token(line, b, i)
            {
                self.post_close_check = PostCloseCheck::Invalid;
                return false;
            }
            if let Some((hashes, after_open)) = match_raw_string_open(b, i) {
                let capture_abi = self.prev == PrevToken::Extern && b[i] == b'r';
                self.prev = PrevToken::None;
                self.abi_buf.clear();
                self.string_mode = Some(StringMode::Raw {
                    hashes,
                    capture_abi,
                });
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
                if matches!(self.prev, PrevToken::Unsafe | PrevToken::Extern) && record_unsafe {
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
                if self.handle_ident(&line[start..i], record_unsafe) {
                    return true;
                }
                continue;
            }
            self.prev = PrevToken::None;
            i += 1;
        }
        false
    }

    fn validate_post_string_token(&mut self, line: &str, b: &[u8], i: usize) -> bool {
        if is_valid_post_string_punct(b[i]) {
            self.post_close_check = PostCloseCheck::Verified;
            return true;
        }
        if is_ident_start(b[i]) {
            let mut end = i + 1;
            while end < b.len() && is_ident_byte(b[end]) {
                end += 1;
            }
            let ident = &line[i..end];
            if matches!(ident, "as" | "if" | "else" | "in" | "match" | "where") {
                self.post_close_check = PostCloseCheck::Verified;
                return true;
            }
        }
        false
    }

    fn advance_in_string(
        &mut self,
        b: &[u8],
        i: &mut usize,
        mode: StringMode,
        record_unsafe: bool,
    ) -> bool {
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
                        if self.post_close_check == PostCloseCheck::WaitingForInitialClose {
                            self.post_close_check = PostCloseCheck::ExpectValidNextToken;
                        }
                        return record_unsafe && capture_abi && is_ffi_abi(&self.abi_buf);
                    }
                    if capture_abi && self.abi_buf.len() < 32 {
                        self.abi_buf.push(b[*i] as char);
                    }
                    *i += 1;
                }
                false
            }
            StringMode::Raw {
                hashes,
                capture_abi,
            } => {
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
                            if self.post_close_check == PostCloseCheck::WaitingForInitialClose {
                                self.post_close_check = PostCloseCheck::ExpectValidNextToken;
                            }
                            return record_unsafe && capture_abi && is_ffi_abi(&self.abi_buf);
                        }
                    }
                    if capture_abi && self.abi_buf.len() < 32 {
                        self.abi_buf.push(b[*i] as char);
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

    fn handle_ident(&mut self, ident: &str, record_unsafe: bool) -> bool {
        if self.prev == PrevToken::Unsafe && matches!(ident, "fn" | "impl" | "trait" | "extern") {
            if record_unsafe {
                return true;
            }
            self.prev = if ident == "extern" {
                PrevToken::Extern
            } else {
                PrevToken::None
            };
            return false;
        }
        if self.prev == PrevToken::AttrOpen && ident == "link" {
            if record_unsafe {
                return true;
            }
            self.prev = PrevToken::None;
            return false;
        }
        if is_ffi_ident(ident) {
            if record_unsafe {
                return true;
            }
            self.prev = PrevToken::None;
            return false;
        }
        self.prev = match ident {
            "unsafe" => PrevToken::Unsafe,
            "extern" => PrevToken::Extern,
            _ => PrevToken::None,
        };
        false
    }
}

fn is_valid_post_string_punct(byte: u8) -> bool {
    matches!(
        byte,
        b';' | b','
            | b')'
            | b']'
            | b'}'
            | b'.'
            | b'?'
            | b'+'
            | b'-'
            | b'*'
            | b'/'
            | b'%'
            | b'='
            | b'!'
            | b'<'
            | b'>'
            | b'&'
            | b'|'
            | b'^'
            | b':'
            | b'@'
    )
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
