//! Playbook catalog and `roles.json` loaders for spawn-time `decide route`.

use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::egress::check_no_egress_sentinel;
use crate::route::{PlaybookSpec, RouteOptions};
use crate::route_types::CatalogProvenance;
pub use crate::route_types::{RoleEntry, RolePoolEntry, RolesCatalog};
use crate::secret::{expand_tilde, expand_tilde_path};

/// Default playbooks directory when neither `--manifest` nor `--playbooks-dir` is given.
pub const DEFAULT_PLAYBOOKS_DIR: &str = "~/.agents/playbooks";

/// Default `roles.json` location.
pub const DEFAULT_ROLES_PATH: &str = "~/.config/crew/roles.json";

/// Built-in 16-playbook fallback catalog used when no local manifest or directory is present.
const BUILTIN_PLAYBOOKS: [(&str, &str, &[&str]); 16] = [
    (
        "threat-model",
        "Repo-grounded threat model, trust boundaries, TOCTOU, symlinks, sandbox escape, secrets, and security fix verification.",
        &[
            "security", "toctou", "ntfs", "symlink", "sandbox", "auth", "secret", "ffi",
        ],
    ),
    (
        "blast-radius",
        "Trace 3-hop downstream semantic, wire, disk, lock, drop-order, and cross-repo impact before merging refactors or contract changes.",
        &[
            "refactor",
            "contract",
            "wire",
            "migration",
            "drop",
            "schema",
        ],
    ),
    (
        "crash-test-and-qa",
        "Crash testing, fault injection, data-safety durability, concurrency, parsers, and Windows VM pre-release QA verification.",
        &[
            "ntfs",
            "winvm",
            "windows",
            "durable",
            "crash",
            "data-safety",
            "wal",
        ],
    ),
    (
        "benchmark-checklist",
        "7 mandatory gates before reporting speedup, throughput, latency, or benchmark regression claims.",
        &["benchmark", "latency", "throughput", "perf", "speedup"],
    ),
    (
        "silent-failures",
        "Audit diffs for swallowed errors, overly broad catches, unjustified fallbacks, or misleading failure telemetry.",
        &["error", "fallback", "telemetry", "catch", "fail-closed"],
    ),
    (
        "type-audit",
        "Audit domain types, state machines, wire contracts, and public structs or enums to make illegal states unrepresentable.",
        &["types", "schema", "serde", "enum", "contract"],
    ),
    (
        "api-contract",
        "Design HTTP, IPC, or service API contracts and strict layered dependency boundaries.",
        &["api", "http", "ipc", "endpoint", "layer"],
    ),
    (
        "cli-contract",
        "Design and audit checklist for agent-facing and human-facing Rust CLIs, exit codes, flags, and JSON envelopes.",
        &["cli", "clap", "flags", "exit", "stdout", "stderr"],
    ),
    (
        "dedupe-review",
        "Pre-merge wheel-reinvention check before adding new helpers, parsers, retry loops, or filesystem utilities.",
        &["dedupe", "helper", "duplicate", "parser", "retry"],
    ),
    (
        "review-intake",
        "Anti-sycophancy verification gate for digesting code review feedback from peers or subagents.",
        &["review", "feedback", "pr", "audit"],
    ),
    (
        "audit-skill",
        "Clean-room pre-install security gate before adopting external skills, plugins, prompt packs, or MCP bundles.",
        &["skill", "plugin", "mcp", "supply-chain"],
    ),
    (
        "no-prose",
        "Audit AGENTS.md, CLAUDE.md, rules files, and system prompts to cut context bloat and enforce rules mechanically.",
        &["rules", "prompt", "agents", "bloat", "tokens"],
    ),
    (
        "ui-strings",
        "Review interactive CLI, TUI, and GUI micro-copy, error messages, progress telemetry, and help text.",
        &["ui", "copy", "tooltip", "microcopy", "help"],
    ),
    (
        "unslop",
        "Tighten docs, READMEs, PR descriptions, commit summaries, and design specs for clarity.",
        &["docs", "readme", "changelog", "spec"],
    ),
    (
        "correct",
        "Structural correction ladder when an agent repeats a mistake or a bug class escapes review.",
        &["regression", "mistake", "invariant", "gate"],
    ),
    (
        "sharpen",
        "Deepen non-trivial research, architecture, or design scope before execution.",
        &["architecture", "design", "research", "plan"],
    ),
];

/// Inspect all file, directory (including followed `.md` entries), and target paths inside
/// `RouteOptions` for `.engram/no-egress` losslessly without `.to_string_lossy()` (P1-1).
pub(crate) fn check_route_options_no_egress(opts: &RouteOptions) -> Option<String> {
    for path in [&opts.manifest_path, &opts.playbooks_dir, &opts.roles_path]
        .into_iter()
        .flatten()
    {
        let expanded = expand_tilde_path(path);
        if let Some(reason) = check_no_egress_sentinel(&expanded).offline_reason() {
            return Some(reason);
        }
    }
    if let Some(dir) = &opts.playbooks_dir {
        let expanded = expand_tilde_path(dir);
        match fs::read_dir(&expanded) {
            Ok(entries) => {
                for entry_res in entries {
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(err) => {
                            return Some(format!(
                                "offline mode (fail-closed): failed to read playbooks dir entry: {err}"
                            ));
                        }
                    };
                    let p = entry.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("md")
                        && let Some(reason) = check_no_egress_sentinel(&p).offline_reason()
                    {
                        return Some(reason);
                    }
                }
            }
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                return Some(format!(
                    "offline mode (fail-closed): failed to read playbooks dir {}: {err}",
                    expanded.display()
                ));
            }
            Err(_) => {}
        }
    }
    for raw_target in &opts.paths {
        let expanded = expand_tilde(raw_target);
        if let Some(reason) = check_no_egress_sentinel(&expanded).offline_reason() {
            return Some(reason);
        }
    }
    None
}

/// Loaded playbook catalog paired with any zero-egress sentinel reason discovered on the
/// actual manifest, directory, default playbooks path, or followed `.md` entry (P1-1).
pub(crate) struct LoadedPlaybooks {
    pub(crate) playbooks: Vec<PlaybookSpec>,
    pub(crate) offline_reason: Option<String>,
}

fn parse_roles_file(path: &Path, offline: Option<String>) -> Result<RolesCatalog, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read roles file {}: {err}", path.display()))?;
    let mut catalog: RolesCatalog = serde_json::from_str(&raw)
        .map_err(|err| format!("invalid roles JSON {}: {err}", path.display()))?;
    catalog.absent = false;
    catalog.validate()?;
    catalog.no_egress_reason = offline.or(catalog.no_egress_reason);
    catalog.provenance = CatalogProvenance::Verified;
    Ok(catalog)
}

/// Load and strictly validate a `RolesCatalog` from an explicit path or default
/// `~/.config/crew/roles.json`, checking the actual resolved path for `.engram/no-egress`
/// and preserving the sentinel decision on the returned `RolesCatalog` (P1-1).
pub(crate) fn load_roles_checked(explicit_path: Option<&Path>) -> Result<RolesCatalog, String> {
    if let Some(raw_path) = explicit_path {
        let path = expand_tilde_path(raw_path);
        let offline = check_no_egress_sentinel(&path).offline_reason();
        return parse_roles_file(&path, offline);
    }
    let default_path = expand_tilde(DEFAULT_ROLES_PATH);
    let offline = check_no_egress_sentinel(&default_path).offline_reason();
    match fs::symlink_metadata(&default_path) {
        Ok(_) => parse_roles_file(&default_path, offline),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut catalog = RolesCatalog::absent();
            catalog.no_egress_reason = offline;
            Ok(catalog)
        }
        Err(err) => Err(format!(
            "failed to stat default roles file {}: {err}",
            default_path.display()
        )),
    }
}

/// Load and strictly validate a `RolesCatalog` from an explicit path or default
/// `~/.config/crew/roles.json`, preserving any `.engram/no-egress` reason on the catalog.
pub fn load_roles_catalog(explicit_path: Option<&Path>) -> Result<RolesCatalog, String> {
    load_roles_checked(explicit_path)
}

/// Load candidate playbooks while enforcing `.engram/no-egress` sentinel checks on the
/// actual manifest, directory, default playbooks path, AND every followed `.md` entry.
pub(crate) fn load_playbooks_checked(
    manifest_path: Option<&Path>,
    playbooks_dir: Option<&Path>,
) -> Result<LoadedPlaybooks, String> {
    if let Some(raw_path) = manifest_path {
        let path = expand_tilde_path(raw_path);
        let offline_reason = check_no_egress_sentinel(&path).offline_reason();
        let mut playbooks = load_playbooks_from_manifest(&path)?;
        stamp_playbooks_no_egress(&mut playbooks, offline_reason.as_deref());
        return Ok(LoadedPlaybooks {
            playbooks,
            offline_reason,
        });
    }
    if let Some(raw_dir) = playbooks_dir {
        let dir = expand_tilde_path(raw_dir);
        return load_playbooks_from_dir_checked(&dir);
    }
    let default_dir = expand_tilde(DEFAULT_PLAYBOOKS_DIR);
    let default_offline = check_no_egress_sentinel(&default_dir).offline_reason();
    match fs::symlink_metadata(&default_dir) {
        Ok(_) => {
            let meta = fs::metadata(&default_dir).map_err(|err| {
                format!(
                    "failed to stat default playbooks dir {}: {err}",
                    default_dir.display()
                )
            })?;
            if !meta.is_dir() {
                return Err(format!(
                    "default playbooks path {} is not a directory",
                    default_dir.display()
                ));
            }
            let mut loaded = load_playbooks_from_dir_checked(&default_dir)?;
            if loaded.offline_reason.is_none() {
                loaded.offline_reason = default_offline;
            }
            let mut playbooks = if !loaded.playbooks.is_empty() {
                loaded.playbooks
            } else {
                builtin_playbooks()
            };
            stamp_playbooks_no_egress(&mut playbooks, loaded.offline_reason.as_deref());
            Ok(LoadedPlaybooks {
                playbooks,
                offline_reason: loaded.offline_reason,
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut playbooks = builtin_playbooks();
            stamp_playbooks_no_egress(&mut playbooks, default_offline.as_deref());
            Ok(LoadedPlaybooks {
                playbooks,
                offline_reason: default_offline,
            })
        }
        Err(err) => Err(format!(
            "failed to stat default playbooks dir {}: {err}",
            default_dir.display()
        )),
    }
}

/// Load candidate playbooks from an explicit manifest, a playbooks directory,
/// default `~/.agents/playbooks`, or the built-in 16-playbook catalog, preserving
/// any `.engram/no-egress` sentinel decision on every returned `PlaybookSpec`.
pub fn load_playbooks(
    manifest_path: Option<&Path>,
    playbooks_dir: Option<&Path>,
) -> Result<Vec<PlaybookSpec>, String> {
    let loaded = load_playbooks_checked(manifest_path, playbooks_dir)?;
    if loaded.playbooks.is_empty()
        && let Some(reason) = loaded.offline_reason
    {
        return Err(format!(
            "refusing to return empty playbook list without no-egress provenance: {reason}"
        ));
    }
    Ok(loaded.playbooks)
}

fn stamp_playbooks_no_egress(playbooks: &mut [PlaybookSpec], reason: Option<&str>) {
    if let Some(r) = reason {
        for pb in playbooks {
            if pb.no_egress_reason.is_none() {
                pb.no_egress_reason = Some(r.to_owned());
            }
        }
    }
}

/// Return the built-in 16-playbook catalog.
pub fn builtin_playbooks() -> Vec<PlaybookSpec> {
    BUILTIN_PLAYBOOKS
        .iter()
        .map(|(id, desc, tags)| PlaybookSpec {
            id: (*id).to_owned(),
            description: (*desc).to_owned(),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            globs: Vec::new(),
            no_egress_reason: None,
            provenance: CatalogProvenance::Verified,
        })
        .collect()
}

fn load_playbooks_from_manifest(path: &Path) -> Result<Vec<PlaybookSpec>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read manifest {}: {err}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|err| format!("invalid manifest JSON {}: {err}", path.display()))?;

    let items = val
        .as_array()
        .or_else(|| val.get("playbooks").and_then(Value::as_array))
        .or_else(|| val.get("entries").and_then(Value::as_array))
        .ok_or_else(|| {
            format!(
                "manifest {} must be a JSON array or object with 'playbooks'/'entries'",
                path.display()
            )
        })?;

    let mut out = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if let Some(layer) = obj.get("layer").and_then(Value::as_str)
            && !layer.eq_ignore_ascii_case("playbook")
            && !layer.eq_ignore_ascii_case("playbooks")
        {
            continue;
        }
        let Some(id) = obj.get("id").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if id.is_empty() {
            continue;
        }
        let description = obj
            .get("description")
            .or_else(|| obj.get("trigger"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let tags = parse_string_list(obj.get("tags").or_else(|| obj.get("playbook_tags")));
        let globs = parse_string_list(obj.get("globs"));
        let no_egress_reason = obj
            .get("no_egress_reason")
            .filter(|v| !v.is_null())
            .map(|v| {
                v.as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("manifest marked no_egress_reason")
                    .to_owned()
            });
        out.push(PlaybookSpec {
            id: id.to_owned(),
            description,
            tags,
            globs,
            no_egress_reason,
            provenance: CatalogProvenance::Verified,
        });
    }
    if out.is_empty() {
        return Err(format!(
            "manifest {} contained no playbook entries",
            path.display()
        ));
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

fn load_playbooks_from_dir_checked(dir: &Path) -> Result<LoadedPlaybooks, String> {
    let mut offline_reason = check_no_egress_sentinel(dir).offline_reason();
    if !dir.is_dir() {
        return Err(format!("playbooks directory not found: {}", dir.display()));
    }
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read playbooks dir {}: {err}", dir.display()))?;
    let mut out = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            format!(
                "failed to read playbooks dir entry in {}: {err}",
                dir.display()
            )
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        // Check EVERY followed `.md` entry (including symlinks pointing into protected repos).
        if offline_reason.is_none() {
            offline_reason = check_no_egress_sentinel(&path).offline_reason();
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            return Err(format!(
                "playbook entry has non-UTF-8 or empty filename: {}",
                path.display()
            ));
        };
        let content = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read playbook file {}: {err}", path.display()))?;
        let description = summarize_playbook_markdown(&content);
        let tags = stem
            .split(['-', '_'])
            .filter(|t| t.len() >= 2)
            .map(str::to_ascii_lowercase)
            .collect();
        out.push(PlaybookSpec {
            id: stem.to_owned(),
            description,
            tags,
            globs: Vec::new(),
            no_egress_reason: None,
            provenance: CatalogProvenance::Verified,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    stamp_playbooks_no_egress(&mut out, offline_reason.as_deref());
    Ok(LoadedPlaybooks {
        playbooks: out,
        offline_reason,
    })
}

fn summarize_playbook_markdown(content: &str) -> String {
    let mut parts = Vec::new();
    for line in content.lines().take(12) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("---") || trimmed.starts_with("##") {
            if !parts.is_empty() && trimmed.starts_with("##") {
                break;
            }
            continue;
        }
        parts.push(trimmed.trim_start_matches('#').trim());
        if parts.len() >= 2 {
            break;
        }
    }
    parts.join(" — ")
}

fn parse_string_list(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
