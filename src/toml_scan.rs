//! Minimal zero-dependency TOML v1.0 syntax helpers for `cargo_ffi_scan`.
//!
//! Handles bare/basic/literal keys, dotted keys, `[table]` / `[[array]]` headers, inline
//! table value skipping, triple-quoted multiline delimiters (`"""` / `'''`), and full TOML
//! basic-string escape decoding (`\b`, `\t`, `\n`, `\f`, `\r`, `\"`, `\\`, `\uXXXX`, `\UXXXXXXXX`).

pub(crate) fn parse_toml_table_header(clean: &str) -> Option<Vec<String>> {
    let inner = clean
        .strip_prefix("[[")
        .and_then(|s| s.strip_suffix("]]"))
        .or_else(|| clean.strip_prefix('[').and_then(|s| s.strip_suffix(']')))?
        .trim();
    if inner.is_empty() {
        return None;
    }
    let (segments, end) = parse_toml_dotted_key(inner, 0)?;
    (end == inner.len() && !segments.is_empty()).then_some(segments)
}

pub(crate) fn parse_toml_assignment(clean: &str) -> Option<(Vec<String>, &str)> {
    let (lhs, next) = parse_toml_dotted_key(clean, 0)?;
    let b = clean.as_bytes();
    let eq = skip_ws(b, next);
    if eq >= b.len() || b[eq] != b'=' {
        return None;
    }
    Some((lhs, clean[eq + 1..].trim()))
}

pub(crate) fn parse_toml_dotted_key(s: &str, start: usize) -> Option<(Vec<String>, usize)> {
    let b = s.as_bytes();
    let mut i = skip_ws(b, start);
    let mut segments = Vec::new();
    loop {
        let (seg, next) = parse_toml_key_segment_at(s, i)?;
        segments.push(seg);
        i = skip_ws(b, next);
        if i < b.len() && b[i] == b'.' {
            i = skip_ws(b, i + 1);
            continue;
        }
        return Some((segments, i));
    }
}

pub(crate) fn parse_toml_key_segment_at(s: &str, start: usize) -> Option<(String, usize)> {
    let b = s.as_bytes();
    if start >= b.len() {
        return None;
    }
    if b[start] == b'"' || b[start] == b'\'' {
        return parse_toml_string_at(s, start);
    }
    let mut i = start;
    while i < b.len() && is_toml_bare_key_char(b[i]) {
        i += 1;
    }
    (i > start).then(|| (s[start..i].to_owned(), i))
}

pub(crate) fn parse_toml_string_at(s: &str, start: usize) -> Option<(String, usize)> {
    let b = s.as_bytes();
    if start >= b.len() {
        return None;
    }
    if is_triple_quote(b, start, b'"') {
        let after = find_closing_triple_quote(b, start + 3, b'"', true)?;
        let close_start = after.checked_sub(3)?;
        let decoded = decode_toml_basic_string(&s[start + 3..close_start])?;
        return Some((decoded, after));
    }
    if is_triple_quote(b, start, b'\'') {
        let after = find_closing_triple_quote(b, start + 3, b'\'', false)?;
        let close_start = after.checked_sub(3)?;
        return Some((s[start + 3..close_start].to_owned(), after));
    }
    if b[start] == b'"' {
        let end = skip_toml_quoted(b, start);
        if end < start + 2 || b[end - 1] != b'"' {
            return None;
        }
        let decoded = decode_toml_basic_string(&s[start + 1..end - 1])?;
        return Some((decoded, end));
    }
    if b[start] == b'\'' {
        let end = skip_toml_quoted(b, start);
        if end < start + 2 || b[end - 1] != b'\'' {
            return None;
        }
        return Some((s[start + 1..end - 1].to_owned(), end));
    }
    None
}

pub(crate) fn decode_toml_basic_string(inner: &str) -> Option<String> {
    decode_toml_basic_string_impl(inner, false)
}

pub(crate) fn decode_toml_multiline_basic(inner: &str) -> Option<String> {
    decode_toml_basic_string_impl(inner, true)
}

fn decode_toml_basic_string_impl(inner: &str, multiline: bool) -> Option<String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next()? {
            'b' => out.push('\u{0008}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{000C}'),
            'r' => out.push('\r'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'u' => out.push(decode_unicode_escape(&mut chars, 4)?),
            'U' => out.push(decode_unicode_escape(&mut chars, 8)?),
            c if multiline && matches!(c, ' ' | '\t' | '\r' | '\n') => {
                while chars
                    .peek()
                    .is_some_and(|w| matches!(w, ' ' | '\t' | '\r' | '\n'))
                {
                    chars.next();
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

fn decode_unicode_escape(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    digits: usize,
) -> Option<char> {
    let mut hex = String::with_capacity(digits);
    for _ in 0..digits {
        let c = chars.next()?;
        if !c.is_ascii_hexdigit() {
            return None;
        }
        hex.push(c);
    }
    u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
}

pub(crate) fn for_each_toml_inline_entry_from<'a, F>(
    table: &'a str,
    mut i: usize,
    mut visit: F,
) -> bool
where
    F: FnMut(&[String], &'a str) -> bool,
{
    let b = table.as_bytes();
    while i < b.len() {
        i = skip_ws(b, i);
        if i >= b.len() || b[i] == b'}' {
            break;
        }
        if matches!(b[i], b',' | b']') {
            i += 1;
            continue;
        }
        let Some((key, next)) = parse_toml_dotted_key(table, i) else {
            break;
        };
        i = skip_ws(b, next);
        if i >= b.len() || b[i] != b'=' {
            break;
        }
        i = skip_ws(b, i + 1);
        if i >= b.len() {
            break;
        }
        if visit(&key, &table[i..]) {
            return true;
        }
        i = skip_toml_inline_value(b, i);
    }
    false
}

/// Determine the TOML dotted key whose multiline value starts immediately after `prefix`
/// (supports top-level `key =`, inline tables `a = { ..., key =`, and trailing `, key =`).
pub(crate) fn pending_multiline_target_key(prefix: &str) -> Option<Vec<String>> {
    let trimmed = prefix.trim();
    if let Some((lhs, rhs)) = parse_toml_assignment(trimmed) {
        if rhs.is_empty() {
            return Some(lhs);
        }
        return rhs
            .starts_with('{')
            .then(|| pending_inline_table_key(rhs))
            .flatten();
    }
    trimmed
        .starts_with([',', ']'])
        .then(|| pending_inline_entries_key(trimmed, 0))
        .flatten()
}

/// If `table` is an incomplete inline-table prefix ending immediately after `key =`,
/// return the dotted key segments of that final incomplete entry (including nested `{`).
fn pending_inline_table_key(table: &str) -> Option<Vec<String>> {
    table
        .starts_with('{')
        .then(|| pending_inline_entries_key(table, 1))
        .flatten()
}

/// Parse comma-separated inline-table entries starting at `i` (e.g. after `{` or after a
/// closing multiline string `, key =`), returning the trailing incomplete key if present.
fn pending_inline_entries_key(s: &str, mut i: usize) -> Option<Vec<String>> {
    let b = s.as_bytes();
    while i < b.len() {
        i = skip_ws(b, i);
        if i >= b.len() || b[i] == b'}' {
            return None;
        }
        if matches!(b[i], b',' | b']') {
            i += 1;
            continue;
        }
        let (key, next) = parse_toml_dotted_key(s, i)?;
        i = skip_ws(b, next);
        if i >= b.len() || b[i] != b'=' {
            return None;
        }
        i = skip_ws(b, i + 1);
        if i >= b.len() {
            return Some(key);
        }
        if b[i] == b'{'
            && let Some(nested) = pending_inline_table_key(&s[i..])
        {
            return Some(nested);
        }
        i = skip_toml_inline_value(b, i);
    }
    None
}

pub(crate) fn for_each_toml_array_string<F>(array: &str, mut visit: F) -> bool
where
    F: FnMut(&str) -> bool,
{
    if !array.starts_with('[') {
        return false;
    }
    let b = array.as_bytes();
    let mut i = 1;
    while i < b.len() {
        if b[i] == b']' {
            break;
        }
        if b[i] == b'"' || b[i] == b'\'' {
            if let Some((val, end)) = parse_toml_string_at(array, i) {
                if visit(&val) {
                    return true;
                }
                i = end;
                continue;
            }
            i = skip_toml_quoted(b, i);
            continue;
        }
        i += 1;
    }
    false
}

fn skip_toml_inline_value(b: &[u8], start: usize) -> usize {
    let mut i = start;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    while i < b.len() {
        if is_triple_quote(b, i, b'"') || is_triple_quote(b, i, b'\'') {
            let q = b[i];
            i = find_closing_triple_quote(b, i + 3, q, q == b'"').unwrap_or(b.len());
            continue;
        }
        if b[i] == b'"' || b[i] == b'\'' {
            i = skip_toml_quoted(b, i);
            continue;
        }
        match b[i] {
            b'{' => brace_depth += 1,
            b'}' if brace_depth > 0 => brace_depth -= 1,
            b'}' => return i,
            b'[' => bracket_depth += 1,
            b']' if bracket_depth > 0 => bracket_depth -= 1,
            b',' if brace_depth == 0 && bracket_depth == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    b.len()
}

pub(crate) fn is_valid_toml_continuation(clean: &str) -> bool {
    let b = clean.as_bytes();
    if b.is_empty() || is_triple_quote(b, 0, b'"') || is_triple_quote(b, 0, b'\'') {
        return false;
    }
    matches!(
        b[0],
        b'"' | b'\'' | b'{' | b'}' | b'[' | b']' | b',' | b'0'..=b'9' | b'-' | b'+'
    ) || clean.starts_with("true")
        || clean.starts_with("false")
}

pub(crate) fn preceded_by_value_introducer(b: &[u8], pos: usize) -> bool {
    let mut j = pos;
    while j > 0 && b[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    j > 0 && matches!(b[j - 1], b'=' | b'[' | b',')
}

pub(crate) fn is_triple_quote(b: &[u8], i: usize, quote: u8) -> bool {
    i + 2 < b.len() && b[i] == quote && b[i + 1] == quote && b[i + 2] == quote
}

pub(crate) fn find_closing_triple_quote(
    b: &[u8],
    start: usize,
    quote: u8,
    allow_escapes: bool,
) -> Option<usize> {
    let mut i = start;
    while i < b.len() {
        if allow_escapes && b[i] == b'\\' && i + 1 < b.len() {
            i += 2;
            continue;
        }
        if is_triple_quote(b, i, quote) {
            while i < b.len() && b[i] == quote {
                i += 1;
            }
            return Some(i);
        }
        i += 1;
    }
    None
}

pub(crate) fn skip_toml_quoted(bytes: &[u8], start: usize) -> usize {
    let q = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if q == b'"' && bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == q {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

pub(crate) fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn is_toml_bare_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}
