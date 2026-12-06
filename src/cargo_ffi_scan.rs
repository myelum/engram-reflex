//! Deterministic TOML/lockfile FFI dependency scanner for offline `pr.v1` extraction.
//!
//! Tracks TOML table sections and multiline strings (`"""..."""` / `'''...'''`) across hunk
//! post-image lines, unquotes basic/literal TOML keys, and decodes TOML basic-string escapes
//! so renamed/escaped dependencies are detected while multiline prose and `#` comments are ignored.

use crate::toml_scan::{
    decode_toml_multiline_basic, find_closing_triple_quote, for_each_toml_array_string,
    for_each_toml_inline_entry_from, is_triple_quote, is_valid_toml_continuation,
    parse_toml_assignment, parse_toml_string_at, parse_toml_table_header,
    pending_multiline_target_key, preceded_by_value_introducer, skip_toml_quoted,
};

/// Upper bound on buffered bytes for a single pending multiline `package`/`name` value;
/// exceeding this cap on an added line fails closed (`uses_unsafe_ffi = true`, P1-4).
const MAX_PENDING_VALUE_BYTES: usize = 4096;

const FFI_CRATES: [&str; 14] = [
    "windows-sys",
    "windows-targets",
    "windows-core",
    "windows",
    "winapi",
    "libc",
    "bindgen",
    "cxx",
    "cc",
    "libloading",
    "pyo3",
    "jni",
    "napi",
    "libffi",
];

const NON_DEP_SECTIONS: [&str; 10] = [
    "package", "lib", "bin", "example", "test", "bench", "features", "profile", "lints", "badges",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlStrState {
    None,
    MultilineBasic,
    MultilineLiteral,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CargoSection {
    Unknown,
    Dependencies,
    NonDependencies,
}

struct PendingMultilineValue {
    basic: bool,
    from_added: bool,
    overflowed: bool,
    buf: String,
}

impl PendingMultilineValue {
    fn push_part(&mut self, part: &str, separate: bool) {
        if self.overflowed {
            return;
        }
        let extra = usize::from(separate && !self.buf.is_empty() && !part.is_empty());
        if self
            .buf
            .len()
            .saturating_add(extra)
            .saturating_add(part.len())
            > MAX_PENDING_VALUE_BYTES
        {
            self.overflowed = true;
            return;
        }
        if extra == 1 {
            self.buf.push('\n');
        }
        self.buf.push_str(part);
    }
}

/// Stateful cross-line TOML scanner for `Cargo.toml` snippets and diff hunks.
pub(crate) struct CargoTomlScanner {
    str_state: TomlStrState,
    section: CargoSection,
    invalid: bool,
    pending_value: Option<PendingMultilineValue>,
}

impl CargoTomlScanner {
    pub(crate) fn new() -> Self {
        Self::with_initial(TomlStrState::None)
    }

    fn with_initial(str_state: TomlStrState) -> Self {
        Self {
            str_state,
            section: CargoSection::Unknown,
            invalid: false,
            pending_value: None,
        }
    }

    pub(crate) fn scan_line(&mut self, line: &str, record_ffi: bool) -> bool {
        self.scan_line_with_mode(line, record_ffi, false)
    }

    fn scan_line_with_mode(&mut self, line: &str, record_ffi: bool, is_lock: bool) -> bool {
        let code = match self.str_state {
            TomlStrState::MultilineBasic => {
                match self.advance_multiline(line, b'"', true, record_ffi, is_lock) {
                    (true, _) => return true,
                    (false, Some(rem)) => rem,
                    (false, None) => return false,
                }
            }
            TomlStrState::MultilineLiteral => {
                match self.advance_multiline(line, b'\'', false, record_ffi, is_lock) {
                    (true, _) => return true,
                    (false, Some(rem)) => rem,
                    (false, None) => return false,
                }
            }
            TomlStrState::None => {
                let (slice, opened_tail) = self.scan_code_line_state(line);
                if let Some((basic, tail)) = opened_tail
                    && self.maybe_start_pending_multiline(slice, basic, tail, record_ffi, is_lock)
                {
                    return true;
                }
                slice
            }
        };
        let clean = code.trim();
        if clean.is_empty() {
            return false;
        }
        if is_lock {
            if record_ffi && is_cargo_lock_ffi_code_line(clean) {
                return true;
            }
            if parse_toml_table_header(clean).is_none()
                && parse_toml_assignment(clean).is_none()
                && !is_valid_toml_continuation(clean)
            {
                self.invalid = true;
            }
            return false;
        }
        if let Some(segments) = parse_toml_table_header(clean) {
            let (section, header_ffi) = classify_cargo_table_header(&segments);
            self.section = section;
            return record_ffi && header_ffi;
        }
        if let Some((lhs, rhs)) = parse_toml_assignment(clean) {
            return record_ffi
                && self.section != CargoSection::NonDependencies
                && check_cargo_toml_assignment(&lhs, rhs);
        }
        if record_ffi
            && self.section != CargoSection::NonDependencies
            && clean.starts_with([',', ']'])
            && inline_entries_contain_ffi_dep(clean, 0, false, 0)
        {
            return true;
        }
        if !is_valid_toml_continuation(clean) {
            self.invalid = true;
        }
        false
    }

    fn maybe_start_pending_multiline(
        &mut self,
        prefix: &str,
        basic: bool,
        tail: &str,
        record_ffi: bool,
        is_lock: bool,
    ) -> bool {
        let Some(key) = pending_multiline_target_key(prefix) else {
            return false;
        };
        let capture = if is_lock {
            key.len() == 1 && key[0].eq_ignore_ascii_case("name")
        } else {
            self.section != CargoSection::NonDependencies
                && key
                    .last()
                    .is_some_and(|s| s.eq_ignore_ascii_case("package"))
        };
        if !capture {
            return false;
        }
        let mut pending = PendingMultilineValue {
            basic,
            from_added: record_ffi,
            overflowed: false,
            buf: String::new(),
        };
        pending.push_part(tail, false);
        let fail_closed = pending.from_added && pending.overflowed;
        self.pending_value = Some(pending);
        fail_closed
    }

    fn advance_multiline<'a>(
        &mut self,
        line: &'a str,
        quote: u8,
        allow_escapes: bool,
        record_ffi: bool,
        is_lock: bool,
    ) -> (bool, Option<&'a str>) {
        let b = line.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if allow_escapes && b[i] == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if is_triple_quote(b, i, quote) {
                let close_start = i;
                while i < b.len() && b[i] == quote {
                    i += 1;
                }
                self.str_state = TomlStrState::None;
                let mut matched = self.finish_pending_multiline(&line[..close_start], record_ffi);
                let (rest, opened_tail) = self.scan_code_line_state(&line[i..]);
                if let Some((next_basic, next_tail)) = opened_tail
                    && self.maybe_start_pending_multiline(
                        rest, next_basic, next_tail, record_ffi, is_lock,
                    )
                {
                    matched = true;
                }
                let trimmed = rest.trim();
                if !trimmed.is_empty() && !matches!(trimmed.as_bytes()[0], b',' | b'}' | b']') {
                    self.invalid = true;
                }
                return (matched, Some(rest));
            }
            i += 1;
        }
        if let Some(pending) = &mut self.pending_value {
            pending.from_added |= record_ffi;
            pending.push_part(line, true);
            if pending.from_added && pending.overflowed {
                return (true, None);
            }
        }
        (false, None)
    }

    fn finish_pending_multiline(&mut self, tail: &str, record_ffi: bool) -> bool {
        let Some(mut pending) = self.pending_value.take() else {
            return false;
        };
        pending.from_added |= record_ffi;
        if !pending.from_added {
            return false;
        }
        pending.push_part(tail, true);
        if pending.overflowed {
            return true;
        }
        let decoded = if pending.basic {
            decode_toml_multiline_basic(&pending.buf).unwrap_or(pending.buf)
        } else {
            pending.buf
        };
        is_ffi_crate_name(&decoded)
    }

    fn scan_code_line_state<'a>(&mut self, line: &'a str) -> (&'a str, Option<(bool, &'a str)>) {
        let b = line.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'#' {
                return (&line[..i], None);
            }
            if is_triple_quote(b, i, b'"') || is_triple_quote(b, i, b'\'') {
                let q = b[i];
                if !preceded_by_value_introducer(b, i) {
                    self.invalid = true;
                }
                if let Some(after) = find_closing_triple_quote(b, i + 3, q, q == b'"') {
                    i = after;
                    continue;
                }
                let basic = q == b'"';
                self.str_state = if basic {
                    TomlStrState::MultilineBasic
                } else {
                    TomlStrState::MultilineLiteral
                };
                return (&line[..i], Some((basic, &line[i + 3..])));
            }
            if b[i] == b'"' || b[i] == b'\'' {
                i = skip_toml_quoted(b, i);
                continue;
            }
            i += 1;
        }
        (line, None)
    }
}

/// Evaluate a unified diff hunk's post-image lines for `Cargo.toml` (P1-5, P2-1).
///
/// When `starts_at_line_one` is `true` (complete-file diff / hunk starting at line 1), the
/// scanner starts strictly in `TomlStrState::None` so multiline strings opened in context
/// (e.g. `description = """`) deterministically suppress enclosed prose.
///
/// For isolated mid-file hunks (`starts_at_line_one == false`) that contain `"""` or `'''`
/// with no closing delimiter visible in the hunk, the hunk alone is inherently ambiguous:
/// a context line such as `description = """` followed by `+[dependencies]` and
/// `+windows-sys = "1"` is syntactically compatible with both (a) prose inside a multiline
/// description whose closer lies after the hunk, and (b) the closing `"""` of an earlier
/// pre-hunk multiline string followed by real added dependencies. Because `pr.v1`
/// `uses_unsafe_ffi` is a safety-critical fail-closed gate and the offline scanner receives
/// only the diff text (no filesystem full-file read), this scanner intentionally treats that
/// ambiguity as conservative uncertainty and evaluates speculative pre-hunk multiline states
/// (`MultilineBasic` / `MultilineLiteral`), reporting `true` when any valid pre-hunk state
/// parses an added FFI dependency. Full-file diff context (starting at line 1) or including
/// the closing delimiter in the hunk resolves the ambiguity deterministically.
pub(crate) fn scan_cargo_toml_hunk(
    hunk_post_lines: &[(bool, &str)],
    starts_at_line_one: bool,
) -> bool {
    scan_hunk_with_mode(hunk_post_lines, starts_at_line_one, false)
}

/// Evaluate a unified diff hunk's post-image lines for `Cargo.lock` (P1-5).
pub(crate) fn scan_cargo_lock_hunk(
    hunk_post_lines: &[(bool, &str)],
    starts_at_line_one: bool,
) -> bool {
    scan_hunk_with_mode(hunk_post_lines, starts_at_line_one, true)
}

fn scan_hunk_with_mode(
    hunk_post_lines: &[(bool, &str)],
    starts_at_line_one: bool,
    is_lock: bool,
) -> bool {
    if !hunk_post_lines.iter().any(|(added, _)| *added) {
        return false;
    }
    let (found, _) = run_hunk_scan(hunk_post_lines, TomlStrState::None, is_lock);
    if found {
        return true;
    }
    if starts_at_line_one {
        return false;
    }
    for (delim, init) in [
        ("\"\"\"", TomlStrState::MultilineBasic),
        ("'''", TomlStrState::MultilineLiteral),
    ] {
        if hunk_post_lines.iter().any(|(_, l)| l.contains(delim)) {
            let (cand_found, cand_invalid) = run_hunk_scan(hunk_post_lines, init, is_lock);
            if cand_found && !cand_invalid {
                return true;
            }
        }
    }
    false
}

fn run_hunk_scan(
    hunk_post_lines: &[(bool, &str)],
    init: TomlStrState,
    is_lock: bool,
) -> (bool, bool) {
    let mut scanner = CargoTomlScanner::with_initial(init);
    let mut found = false;
    for &(is_added, line) in hunk_post_lines {
        if scanner.scan_line_with_mode(line, is_added, is_lock) {
            found = true;
        }
    }
    (found, scanner.invalid)
}

fn is_cargo_lock_ffi_code_line(clean: &str) -> bool {
    if let Some((lhs, rhs)) = parse_toml_assignment(clean) {
        if lhs.len() == 1 && lhs[0].eq_ignore_ascii_case("name") {
            return parse_toml_string_at(rhs, 0).is_some_and(|(val, _)| is_ffi_crate_name(&val));
        }
        return lhs.len() == 1
            && lhs[0].eq_ignore_ascii_case("dependencies")
            && for_each_toml_array_string(rhs, |val| {
                val.split_whitespace().next().is_some_and(is_ffi_crate_name)
            });
    }
    if let Some((val, end)) = parse_toml_string_at(clean, 0) {
        let rest = clean[end..].trim();
        return (rest.is_empty() || rest == ",")
            && val.split_whitespace().next().is_some_and(is_ffi_crate_name);
    }
    false
}

fn is_ffi_crate_name(raw: &str) -> bool {
    let normalized = raw.trim().to_ascii_lowercase().replace('_', "-");
    FFI_CRATES.contains(&normalized.as_str())
}

fn is_dep_section_name(seg: &str) -> bool {
    matches!(
        seg.to_ascii_lowercase().as_str(),
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

fn classify_cargo_table_header(segments: &[String]) -> (CargoSection, bool) {
    for pair in segments.windows(2) {
        if is_dep_section_name(&pair[0]) {
            return (CargoSection::Dependencies, is_ffi_crate_name(&pair[1]));
        }
    }
    if segments.last().is_some_and(|s| is_dep_section_name(s)) {
        return (CargoSection::Dependencies, false);
    }
    if segments
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("patch"))
    {
        let ffi = segments.get(2).is_some_and(|s| is_ffi_crate_name(s));
        return (CargoSection::Dependencies, ffi);
    }
    if segments
        .first()
        .is_some_and(|s| NON_DEP_SECTIONS.contains(&s.to_ascii_lowercase().as_str()))
    {
        return (CargoSection::NonDependencies, false);
    }
    (CargoSection::Unknown, false)
}

fn check_cargo_toml_assignment(lhs: &[String], rhs: &str) -> bool {
    if lhs.first().is_some_and(|s| is_ffi_crate_name(s)) {
        return true;
    }
    for pair in lhs.windows(2) {
        if is_dep_section_name(&pair[0]) && is_ffi_crate_name(&pair[1]) {
            return true;
        }
    }
    if lhs.first().is_some_and(|s| s.eq_ignore_ascii_case("patch"))
        && lhs.get(2).is_some_and(|s| is_ffi_crate_name(s))
    {
        return true;
    }
    if lhs
        .last()
        .is_some_and(|s| s.eq_ignore_ascii_case("package"))
        && parse_toml_string_at(rhs, 0).is_some_and(|(val, _)| is_ffi_crate_name(&val))
    {
        return true;
    }
    if rhs.starts_with('{') {
        let in_dep_map = lhs.last().is_some_and(|s| is_dep_section_name(s));
        return inline_entries_contain_ffi_dep(rhs, 1, in_dep_map, 0);
    }
    false
}

fn inline_entries_contain_ffi_dep(
    slice: &str,
    start: usize,
    in_dep_map: bool,
    depth: usize,
) -> bool {
    if depth >= 4 {
        return false;
    }
    for_each_toml_inline_entry_from(slice, start, |key, val_slice| {
        if in_dep_map && key.first().is_some_and(|s| is_ffi_crate_name(s)) {
            return true;
        }
        if key
            .last()
            .is_some_and(|s| s.eq_ignore_ascii_case("package"))
            && parse_toml_string_at(val_slice, 0).is_some_and(|(val, _)| is_ffi_crate_name(&val))
        {
            return true;
        }
        if val_slice.starts_with('{') {
            let nested_dep_map = key.last().is_some_and(|s| is_dep_section_name(s));
            return inline_entries_contain_ffi_dep(val_slice, 1, nested_dep_map, depth + 1);
        }
        false
    })
}
