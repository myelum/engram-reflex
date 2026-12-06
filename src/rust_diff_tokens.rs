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
    let rest = after[j..].trim_start_matches(is_rust_whitespace);
    if rest.is_empty() || rest.starts_with("//") {
        return hashes > 0;
    }
    matches!(rest.as_bytes()[0], b';' | b',' | b')' | b']' | b'}')
}

/// Return `true` when a quote at `quote_pos` looks like an in-hunk Rust string opener
/// (e.g. `let s = "`, `let r = r#"`, `log("`, `["`) rather than a pre-hunk string closer.
pub(crate) fn looks_like_in_hunk_string_opener(line: &str, quote_pos: usize) -> bool {
    if looks_like_string_closer_tail(&line[quote_pos + 1..]) {
        return false;
    }
    let before = &line[..quote_pos];
    has_string_literal_prefix(before) || preceded_by_rust_value_introducer(before)
}

fn has_string_literal_prefix(before: &str) -> bool {
    let b = before.as_bytes();
    let mut j = b.len();
    let mut hashes = 0usize;
    while j > 0 && b[j - 1] == b'#' {
        hashes += 1;
        j -= 1;
    }
    if j == 0 {
        return false;
    }
    if hashes > 0 {
        if b[j - 1] != b'r' {
            return false;
        }
        j -= 1;
        if j > 0 && matches!(b[j - 1], b'b' | b'c') {
            j -= 1;
        }
        return !prev_char_is_ident_continue(before, j);
    }
    let last = b[j - 1];
    if !matches!(last, b'r' | b'b' | b'c') {
        return false;
    }
    j -= 1;
    if last == b'r' && j > 0 && matches!(b[j - 1], b'b' | b'c') {
        j -= 1;
    }
    !prev_char_is_ident_continue(before, j)
}

fn preceded_by_rust_value_introducer(before: &str) -> bool {
    let trimmed = before.trim_end_matches(is_rust_whitespace);
    let Some(last_ch) = trimmed.chars().next_back() else {
        return false;
    };
    if last_ch.is_ascii() && is_value_introducer_byte(last_ch as u8) {
        return true;
    }
    if is_ident_continue_char(last_ch) {
        let start = trimmed
            .char_indices()
            .rev()
            .take_while(|&(_, c)| is_ident_continue_char(c))
            .last()
            .map_or(trimmed.len(), |(idx, _)| idx);
        return is_value_introducer_ident(&trimmed[start..]);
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

pub(crate) fn match_raw_string_open(line: &str, i: usize) -> Option<(usize, usize)> {
    let b = line.as_bytes();
    let prefix_len = if b[i] == b'r' {
        1
    } else if i + 1 < b.len() && matches!(b[i], b'b' | b'c') && b[i + 1] == b'r' {
        2
    } else {
        return None;
    };
    if prev_char_is_ident_continue(line, i) {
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

pub(crate) fn match_prefixed_normal_string_open(line: &str, i: usize) -> Option<usize> {
    let b = line.as_bytes();
    if i + 1 < b.len()
        && matches!(b[i], b'b' | b'c')
        && b[i + 1] == b'"'
        && !prev_char_is_ident_continue(line, i)
    {
        return Some(i + 2);
    }
    None
}

pub(crate) fn match_char_or_byte_literal(line: &str, i: usize) -> Option<usize> {
    let b = line.as_bytes();
    let quote_pos = if b[i] == b'\'' {
        i
    } else if i + 1 < b.len()
        && b[i] == b'b'
        && b[i + 1] == b'\''
        && !prev_char_is_ident_continue(line, i)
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

/// Return `true` for every Rust Reference `Pattern_White_Space` character
/// (`\t`, `\n`, `\x0b`, `\x0c`, `\r`, `' '`, U+0085, U+200E LRM, U+200F RLM, U+2028,
/// U+2029), UTF-8 BOM (`U+FEFF`), and standard Unicode whitespace.
pub(crate) fn is_rust_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'
            ..='\u{000D}'
                | ' '
                | '\u{0085}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{FEFF}'
    ) || ch.is_whitespace()
}

const fn is_other_id_start(ch: char) -> bool {
    matches!(
        ch,
        '\u{1885}' | '\u{1886}' | '\u{2118}' | '\u{212E}' | '\u{309B}' | '\u{309C}'
    )
}

const fn is_other_id_continue(ch: char) -> bool {
    matches!(
        ch,
        '\u{00B7}'
            | '\u{0387}'
            | '\u{1369}'..='\u{1371}'
            | '\u{19DA}'
            | '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

/// Return `true` when `ch` can start a Rust identifier (`_` + Unicode `Alphabetic` +
/// all 6 UAX #31 `Other_ID_Start` scalars), covering 100% of `XID_Start` while strictly
/// excluding all Unicode `Cf` format/bidi controls (`U+061C`, `U+2060`, `U+00AD`,
/// `U+180E`, `U+206A`, `U+200E`, `U+200F`, `U+FEFF`, etc.).
pub(crate) fn is_ident_start_char(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic() || is_other_id_start(ch)
}

/// Return `true` when `ch` can continue a Rust identifier (`_` + Unicode `Alphanumeric` +
/// `Other_ID_Start` + `Other_ID_Continue`/combining marks), strictly excluding all Unicode
/// `Cf` format/bidi controls and Rust `Pattern_White_Space`.
pub(crate) fn is_ident_continue_char(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric() || is_other_id_start(ch) || is_other_id_continue(ch)
}

fn prev_char_is_ident_continue(line: &str, i: usize) -> bool {
    line.get(..i)
        .and_then(|prefix| prefix.chars().next_back())
        .is_some_and(is_ident_continue_char)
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
