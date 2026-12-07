//! Stateless Cargo manifest and lockfile FFI dependency classification rules.

use crate::toml_scan::{
    for_each_toml_array_string, for_each_toml_inline_entry_from, parse_toml_assignment,
    parse_toml_string_at,
};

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
pub(crate) enum CargoSection {
    Unknown,
    Dependencies,
    NonDependencies,
}

pub(crate) fn is_cargo_lock_ffi_code_line(clean: &str) -> bool {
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

pub(crate) fn is_ffi_crate_name(raw: &str) -> bool {
    let normalized = raw.trim().to_ascii_lowercase().replace('_', "-");
    FFI_CRATES.contains(&normalized.as_str())
}

fn is_dep_section_name(seg: &str) -> bool {
    matches!(
        seg.to_ascii_lowercase().as_str(),
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

pub(crate) fn classify_cargo_table_header(segments: &[String]) -> (CargoSection, bool) {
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

pub(crate) fn check_cargo_toml_assignment(lhs: &[String], rhs: &str) -> bool {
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

pub(crate) fn inline_entries_contain_ffi_dep(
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
