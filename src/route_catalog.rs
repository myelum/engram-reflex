//! Playbook catalog and `roles.json` loaders for spawn-time `decide route`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::route::{PlaybookSpec, Tier};
use crate::secret::expand_tilde;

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

/// Parsed `roles.json` configuration for fail-closed upward floor clamping.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RolesCatalog {
    #[serde(default)]
    pub roles: BTreeMap<String, RoleEntry>,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    /// Distinguishes an absent default roles file from a loaded catalog.
    #[serde(skip)]
    pub absent: bool,
}

impl RolesCatalog {
    /// Construct an absent-catalog marker (triggers fail-closed conservative `Tier::High` floor).
    pub fn absent() -> Self {
        Self {
            roles: BTreeMap::new(),
            aliases: BTreeMap::new(),
            absent: true,
        }
    }

    /// Return `true` when this catalog was loaded (not an absent default file).
    pub const fn is_loaded(&self) -> bool {
        !self.absent
    }

    /// Strictly validate that `roles.json` is non-empty, all pool/effort tiers are valid,
    /// and every alias resolves to a defined role.
    pub fn validate(&self) -> Result<(), String> {
        if self.absent {
            return Ok(());
        }
        if self.roles.is_empty() {
            return Err("invalid roles.json: 'roles' map must be non-empty".to_owned());
        }
        for (role_name, entry) in &self.roles {
            if entry.pool.is_empty() {
                return Err(format!(
                    "invalid roles.json: role {role_name:?} must have at least one pool entry"
                ));
            }
            for pool_entry in &entry.pool {
                if Tier::parse_str(&pool_entry.effort).is_none() {
                    return Err(format!(
                        "invalid roles.json: role {role_name:?} has unrecognized pool effort {:?}",
                        pool_entry.effort
                    ));
                }
                if let Some(when_clause) = &pool_entry.when
                    && when_clause.trim().is_empty()
                {
                    return Err(format!(
                        "invalid roles.json: role {role_name:?} has empty 'when' condition"
                    ));
                }
            }
            for effort in &entry.efforts {
                if Tier::parse_str(effort).is_none() {
                    return Err(format!(
                        "invalid roles.json: role {role_name:?} has unrecognized effort {effort:?}"
                    ));
                }
            }
        }
        for (alias, target) in &self.aliases {
            if !self.roles.contains_key(target) {
                return Err(format!(
                    "invalid roles.json: alias {alias:?} points to unknown role {target:?}"
                ));
            }
        }
        Ok(())
    }
}

/// Single role definition inside `roles.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RoleEntry {
    #[serde(default)]
    pub edits: bool,
    #[serde(default)]
    pub pool: Vec<RolePoolEntry>,
    #[serde(default)]
    pub efforts: Vec<String>,
}

/// Model pool entry inside a role definition.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RolePoolEntry {
    #[serde(default)]
    pub effort: String,
    #[serde(default)]
    pub when: Option<String>,
}

/// Load and strictly validate a `RolesCatalog` from an explicit path or default
/// `~/.config/crew/roles.json`.
pub fn load_roles_catalog(explicit_path: Option<&Path>) -> Result<RolesCatalog, String> {
    if let Some(path) = explicit_path {
        let raw = fs::read_to_string(path)
            .map_err(|err| format!("failed to read roles file {}: {err}", path.display()))?;
        let catalog: RolesCatalog = serde_json::from_str(&raw)
            .map_err(|err| format!("invalid roles JSON {}: {err}", path.display()))?;
        catalog.validate()?;
        return Ok(catalog);
    }
    let default_path = expand_tilde(DEFAULT_ROLES_PATH);
    match fs::symlink_metadata(&default_path) {
        Ok(_) => {
            let raw = fs::read_to_string(&default_path).map_err(|err| {
                format!(
                    "failed to read roles file {}: {err}",
                    default_path.display()
                )
            })?;
            let catalog: RolesCatalog = serde_json::from_str(&raw)
                .map_err(|err| format!("invalid roles JSON {}: {err}", default_path.display()))?;
            catalog.validate()?;
            Ok(catalog)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(RolesCatalog::absent()),
        Err(err) => Err(format!(
            "failed to stat default roles file {}: {err}",
            default_path.display()
        )),
    }
}

/// Load candidate playbooks from an explicit manifest, a playbooks directory,
/// default `~/.agents/playbooks`, or the built-in 16-playbook catalog.
pub fn load_playbooks(
    manifest_path: Option<&Path>,
    playbooks_dir: Option<&Path>,
) -> Result<Vec<PlaybookSpec>, String> {
    if let Some(path) = manifest_path {
        return load_playbooks_from_manifest(path);
    }
    if let Some(dir) = playbooks_dir {
        return load_playbooks_from_dir(dir);
    }
    let default_dir = expand_tilde(DEFAULT_PLAYBOOKS_DIR);
    if default_dir.is_dir() {
        let loaded = load_playbooks_from_dir(&default_dir)?;
        if !loaded.is_empty() {
            return Ok(loaded);
        }
    }
    Ok(builtin_playbooks())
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
        out.push(PlaybookSpec {
            id: id.to_owned(),
            description,
            tags,
            globs,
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

fn load_playbooks_from_dir(dir: &Path) -> Result<Vec<PlaybookSpec>, String> {
    if !dir.is_dir() {
        return Err(format!("playbooks directory not found: {}", dir.display()));
    }
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read playbooks dir {}: {err}", dir.display()))?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let content = fs::read_to_string(&path).unwrap_or_default();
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
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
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
