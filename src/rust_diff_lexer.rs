//! Stateful cross-line Rust code tokenizer for offline `pr.v1` unsafe/FFI detection.
//!
//! Tracks nested `/* /* */ */` block comments, `"..."`/`b"..."`/`c"..."` escaped strings,
//! `r#"..."#`/`br#"..."#` raw strings (including raw ABI literals like `extern r"C"`), and
//! char/byte literals across lines without scanning string or comment contents as code.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StringMode {
    Normal { capture_abi: bool },
    Raw { hashes: usize, capture_abi: bool },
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
    pub(crate) string_mode: Option<StringMode>,
    abi_buf: String,
    prev: PrevToken,
}

impl RustDiffLexer {
    pub(crate) fn new() -> Self {
        Self {
            block_comment_depth: 0,
            string_mode: None,
            abi_buf: String::new(),
            prev: PrevToken::None,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.block_comment_depth = 0;
        self.string_mode = None;
        self.abi_buf.clear();
        self.prev = PrevToken::None;
    }

    /// Lex one source line, returning `true` as soon as unsafe or FFI code is observed.
    pub(crate) fn lex_line(&mut self, line: &str) -> bool {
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
                        return capture_abi && is_ffi_abi(&self.abi_buf);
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
                            return capture_abi && is_ffi_abi(&self.abi_buf);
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
