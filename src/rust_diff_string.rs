//! Cross-line Rust string literal and `extern "ABI"` scanner for `rust_diff_lexer`.

use crate::rust_diff_tokens::{
    decode_rust_string_escape, is_ffi_abi, is_line_continuation_backslash,
    looks_like_string_closer_tail, match_prefixed_normal_string_open, match_raw_string_close,
    match_raw_string_open,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StringKind {
    Normal,
    Raw(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct StringMode {
    pub(crate) kind: StringKind,
    capture_abi: bool,
    abi_from_added: bool,
    pub(crate) opened_closer_like: bool,
    skip_leading_ws: bool,
}

impl StringMode {
    pub(crate) fn plain(kind: StringKind) -> Self {
        Self {
            kind,
            capture_abi: false,
            abi_from_added: false,
            opened_closer_like: false,
            skip_leading_ws: false,
        }
    }
}

pub(crate) enum StringCloseResult {
    StillInside,
    Closed {
        quote_pos: usize,
        abi: Option<ClosedAbi>,
    },
}

pub(crate) struct ClosedAbi {
    pub(crate) is_ffi: bool,
    pub(crate) effective_added: bool,
}

pub(crate) struct StringScanner {
    mode: Option<StringMode>,
    abi_buf: String,
    abi_undecodable: bool,
}

impl StringScanner {
    pub(crate) fn new(initial: Option<StringMode>) -> Self {
        Self {
            mode: initial,
            abi_buf: String::new(),
            abi_undecodable: false,
        }
    }

    pub(crate) fn is_in_string(&self) -> bool {
        self.mode.is_some()
    }

    pub(crate) fn opened_closer_like(&self) -> bool {
        self.mode.is_some_and(|m| m.opened_closer_like)
    }

    pub(crate) fn try_open(
        &mut self,
        line: &str,
        i: usize,
        extern_from_added: Option<bool>,
        allow_closer_like: bool,
        record_unsafe: bool,
    ) -> Option<usize> {
        let b = line.as_bytes();
        if let Some((hashes, after_open)) = match_raw_string_open(line, i) {
            self.enter(
                StringKind::Raw(hashes),
                extern_from_added.filter(|_| b[i] == b'r'),
                false,
                record_unsafe,
            );
            return Some(after_open);
        }
        if let Some(after_open) = match_prefixed_normal_string_open(line, i) {
            self.mode = Some(StringMode::plain(StringKind::Normal));
            return Some(after_open);
        }
        if b[i] == b'"' {
            let closer_like = allow_closer_like && looks_like_string_closer_tail(&line[i + 1..]);
            self.enter(
                StringKind::Normal,
                extern_from_added,
                closer_like,
                record_unsafe,
            );
            return Some(i + 1);
        }
        None
    }

    fn enter(
        &mut self,
        kind: StringKind,
        extern_from_added: Option<bool>,
        opened_closer_like: bool,
        record_unsafe: bool,
    ) {
        let (capture_abi, abi_from_added) = match extern_from_added {
            Some(from_added) => (true, from_added || record_unsafe),
            None => (false, false),
        };
        self.abi_buf.clear();
        self.abi_undecodable = false;
        self.mode = Some(StringMode {
            kind,
            capture_abi,
            abi_from_added,
            opened_closer_like,
            skip_leading_ws: false,
        });
    }

    pub(crate) fn advance(
        &mut self,
        line: &str,
        i: &mut usize,
        record_unsafe: bool,
    ) -> StringCloseResult {
        let Some(mut mode) = self.mode else {
            return StringCloseResult::StillInside;
        };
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
                    let quote_pos = *i;
                    *i += 1;
                    return self.finish_close(quote_pos, mode.capture_abi, effective_added);
                }
                StringKind::Raw(hashes) => {
                    if let Some(after) = match_raw_string_close(b, *i, hashes) {
                        let quote_pos = *i;
                        *i = after;
                        return self.finish_close(quote_pos, mode.capture_abi, effective_added);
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
        self.mode = Some(mode);
        StringCloseResult::StillInside
    }

    fn finish_close(
        &mut self,
        quote_pos: usize,
        capture_abi: bool,
        effective_added: bool,
    ) -> StringCloseResult {
        self.mode = None;
        let abi = capture_abi.then(|| ClosedAbi {
            is_ffi: is_ffi_abi(&self.abi_buf, self.abi_undecodable),
            effective_added,
        });
        StringCloseResult::Closed { quote_pos, abi }
    }

    fn push_abi_char(&mut self, ch: char) {
        if self.abi_buf.len() + ch.len_utf8() <= 32 {
            self.abi_buf.push(ch);
        } else {
            self.abi_undecodable = true;
        }
    }
}
