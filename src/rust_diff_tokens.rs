//! Stateless Rust token, string-escape, and FFI ABI helpers for `rust_diff_lexer`.

/// Decode a Rust normal-string escape starting at `b[i] == b'\\'`.
///
/// Supports `\\`, `\"`, `\'`, `\n`, `\r`, `\t`, `\0`, `\xHH` (`<= 0x7F`), and `\u{H...}`
/// (1..=6 hex digits with optional interior `_` separators). Returns `None` on invalid or
/// truncated escapes so callers can fail closed.
pub(crate) fn decode_rust_string_escape(b: &[u8], i: usize) -> Option<(char, usize)> {
    let next = *b.get(i + 1)?;
    match next {
        b'\\' => Some(('\\', i + 2)),
        b'"' => Some(('"', i + 2)),
        b'\'' => Some(('\'', i + 2)),
        b'n' => Some(('\n', i + 2)),
        b'r' => Some(('\r', i + 2)),
        b't' => Some(('\t', i + 2)),
        b'0' => Some(('\0', i + 2)),
        b'x' => {
            let hi = hex_val(*b.get(i + 2)?)?;
            let lo = hex_val(*b.get(i + 3)?)?;
            let val = (hi << 4) | lo;
            (val <= 0x7f).then_some((val as char, i + 4))
        }
        b'u' => {
            if *b.get(i + 2)? != b'{' {
                return None;
            }
            let mut j = i + 3;
            let first = hex_val(*b.get(j)?)?;
            let mut val = u32::from(first);
            let mut digits = 1usize;
            j += 1;
            while j < b.len() && b[j] != b'}' {
                if b[j] == b'_' {
                    j += 1;
                    continue;
                }
                let d = hex_val(b[j])?;
                digits += 1;
                if digits > 6 {
                    return None;
                }
                val = (val << 4) | u32::from(d);
                j += 1;
            }
            if b.get(j) == Some(&b'}') {
                char::from_u32(val).map(|ch| (ch, j + 1))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Return `true` when the text immediately after a `"` resembles a closing string delimiter
/// (e.g. `";`, `"#;`, `")`, `"]`, `"}`, or `"#` at EOL / before `//`).
pub(crate) fn looks_like_string_closer_tail(after: &str) -> bool {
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

/// Return `true` when a quote at `quote_pos` looks like an in-hunk Rust string opener
/// (e.g. `let s = "`, `let r = r#"`, `log("`, `["`) rather than a pre-hunk string closer.
pub(crate) fn looks_like_in_hunk_string_opener(line: &str, quote_pos: usize) -> bool {
    if looks_like_string_closer_tail(&line[quote_pos + 1..]) {
        return false;
    }
    let before = &line.as_bytes()[..quote_pos];
    if has_string_literal_prefix(before) {
        return true;
    }
    preceded_by_rust_value_introducer(before)
}

fn has_string_literal_prefix(before: &[u8]) -> bool {
    let mut j = before.len();
    let mut hashes = 0usize;
    while j > 0 && before[j - 1] == b'#' {
        hashes += 1;
        j -= 1;
    }
    if j == 0 {
        return false;
    }
    if hashes > 0 {
        if before[j - 1] != b'r' {
            return false;
        }
        j -= 1;
        if j > 0 && matches!(before[j - 1], b'b' | b'c') {
            j -= 1;
        }
        return j == 0 || !is_ident_byte(before[j - 1]);
    }
    let last = before[j - 1];
    if !matches!(last, b'r' | b'b' | b'c') {
        return false;
    }
    j -= 1;
    if last == b'r' && j > 0 && matches!(before[j - 1], b'b' | b'c') {
        j -= 1;
    }
    j == 0 || !is_ident_byte(before[j - 1])
}

fn preceded_by_rust_value_introducer(before: &[u8]) -> bool {
    let mut end = before.len();
    while end > 0 && before[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end == 0 {
        return false;
    }
    let last = before[end - 1];
    if is_value_introducer_byte(last) {
        return true;
    }
    if is_ident_byte(last) {
        let mut start = end - 1;
        while start > 0 && is_ident_byte(before[start - 1]) {
            start -= 1;
        }
        if let Ok(ident) = std::str::from_utf8(&before[start..end]) {
            return is_value_introducer_ident(ident);
        }
    }
    false
}

pub(crate) fn is_value_introducer_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'=' | b'('
            | b'['
            | b'{'
            | b','
            | b':'
            | b'+'
            | b'>'
            | b'&'
            | b'!'
            | b'|'
            | b'?'
            | b'*'
            | b'-'
            | b'/'
            | b'%'
            | b'^'
            | b'<'
    )
}

pub(crate) fn is_value_introducer_ident(ident: &str) -> bool {
    matches!(
        ident,
        "return" | "break" | "yield" | "else" | "in" | "match"
    )
}

/// Return `true` when `byte` can legally begin a Rust statement separator, closing delimiter,
/// indexing/block opener, method/range access, try operator, or binary operator immediately
/// after a closing string/byte-string/raw-string literal (`"..." ;`, `b"..."[i]`,
/// `if x == "..." {`, `"..."?`, `"...".len()`, `"..." - rhs`, `"=>`, etc.).
///
/// Under the offline `pr.v1` fail-closed ambiguity policy on partial diffs (matching
/// `src/cargo_ffi_scan.rs`), a hunk such as `let s = "\n+[unsafe { 0 }];\n";` is lexically
/// compatible with both enclosed string prose and a pre-hunk byte string closed by `"` and
/// indexed by `[unsafe { 0 }]`. Any valid Rust post-string continuation preserves the
/// `uses_unsafe_ffi: true` finding, whereas unambiguous enclosed prose starting with a
/// non-post-string token (e.g. `let s = "\n+unsafe {}\n";`) stays `false`.
pub(crate) fn is_post_string_delimiter_byte(byte: u8) -> bool {
    matches!(
        byte,
        b';' | b','
            | b')'
            | b']'
            | b'}'
            | b'['
            | b'{'
            | b'.'
            | b'?'
            | b'='
            | b'!'
            | b'<'
            | b'>'
            | b'|'
            | b'&'
            | b'+'
            | b'-'
            | b'*'
            | b'/'
            | b'%'
            | b'^'
    )
}

/// Return `true` when `ident` can legally appear immediately after a closing string literal
/// in valid Rust (`"..." as *const str`, `match s { "..." if cond => ... }`,
/// `let b"x" = b"..." else { ... };`).
pub(crate) fn is_post_string_keyword(ident: &str) -> bool {
    matches!(ident, "as" | "if" | "else")
}

pub(crate) fn match_raw_string_open(b: &[u8], i: usize) -> Option<(usize, usize)> {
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

pub(crate) fn match_prefixed_normal_string_open(b: &[u8], i: usize) -> Option<usize> {
    if i + 1 < b.len()
        && matches!(b[i], b'b' | b'c')
        && b[i + 1] == b'"'
        && (i == 0 || !is_ident_byte(b[i - 1]))
    {
        return Some(i + 2);
    }
    None
}

pub(crate) fn match_char_or_byte_literal(b: &[u8], i: usize) -> Option<usize> {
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

/// Advance `i` across nested Rust `/* ... */` block comments, updating `depth`.
pub(crate) fn advance_block_comment(b: &[u8], i: &mut usize, depth: &mut usize) {
    while *i < b.len() && *depth > 0 {
        if *i + 1 < b.len() && b[*i] == b'/' && b[*i + 1] == b'*' {
            *depth += 1;
            *i += 2;
        } else if *i + 1 < b.len() && b[*i] == b'*' && b[*i + 1] == b'/' {
            *depth -= 1;
            *i += 2;
        } else {
            *i += 1;
        }
    }
}

/// Match a closing raw-string delimiter `"` followed by `hashes` `#` bytes at `b[i]`,
/// returning the byte index immediately after the closing delimiter.
pub(crate) fn match_raw_string_close(b: &[u8], i: usize, hashes: usize) -> Option<usize> {
    if b[i] != b'"' || i + hashes >= b.len() {
        return None;
    }
    b[i + 1..=i + hashes]
        .iter()
        .all(|&c| c == b'#')
        .then_some(i + 1 + hashes)
}

/// Return `true` when `b[i]` is a Rust string line-continuation backslash at end-of-line.
pub(crate) fn is_line_continuation_backslash(b: &[u8], i: usize) -> bool {
    i + 1 == b.len() || (i + 2 == b.len() && b[i + 1] == b'\r')
}

/// Return `true` when `ch` can start a Rust identifier (ASCII `[A-Za-z_]` or non-ASCII
/// Unicode non-whitespace/non-control scalar, covering XID_Start with zero extra crates).
pub(crate) fn is_ident_start_char(ch: char) -> bool {
    ch.is_ascii_alphabetic()
        || ch == '_'
        || (!ch.is_ascii() && !ch.is_whitespace() && !ch.is_control())
}

/// Return `true` when `ch` can continue a Rust identifier (ASCII `[A-Za-z0-9_]` or
/// non-ASCII Unicode non-whitespace/non-control scalar, covering XID_Continue).
pub(crate) fn is_ident_continue_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || ch == '_'
        || (!ch.is_ascii() && !ch.is_whitespace() && !ch.is_control())
}

/// Scan a Rust identifier starting at byte offset `start` in `line`, returning its end byte offset.
pub(crate) fn scan_ident_end(line: &str, start: usize) -> Option<usize> {
    let mut chars = line.get(start..)?.chars();
    let first = chars.next()?;
    if !is_ident_start_char(first) {
        return None;
    }
    let mut end = start + first.len_utf8();
    for ch in chars {
        if !is_ident_continue_char(ch) {
            break;
        }
        end += ch.len_utf8();
    }
    Some(end)
}

pub(crate) fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// Fail-closed ABI check: any undecodable ABI literal or any ABI other than exact `"Rust"`
/// is treated as a foreign-function ABI (P1-3).
pub(crate) fn is_ffi_abi(abi: &str, undecodable: bool) -> bool {
    undecodable || abi != "Rust"
}

pub(crate) fn is_ffi_attr(ident: &str) -> bool {
    matches!(
        ident,
        "link"
            | "link_name"
            | "link_ordinal"
            | "no_mangle"
            | "export_name"
            | "link_section"
            | "unsafe"
    )
}

pub(crate) fn is_ffi_ident(ident: &str) -> bool {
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
