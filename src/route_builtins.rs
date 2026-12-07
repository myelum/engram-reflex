//! Built-in 16-playbook fallback catalog for spawn-time `decide route`.

use crate::route::PlaybookSpec;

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

/// Return the built-in 16-playbook catalog.
pub fn builtin_playbooks() -> Vec<PlaybookSpec> {
    BUILTIN_PLAYBOOKS
        .iter()
        .map(|(id, desc, tags)| {
            PlaybookSpec::new_verified(
                (*id).to_owned(),
                (*desc).to_owned(),
                tags.iter().map(|t| (*t).to_owned()).collect(),
                Vec::new(),
                None,
            )
        })
        .collect()
}
