//! CLI argument definitions and handlers for ELR v2.0 subcommands (`extract` and `route`).

use std::fs;
use std::path::PathBuf;
use std::str::FromStr as _;

use clap::Args;
use serde_json::Value;

use engram_reflex::secret::expand_tilde;
use engram_reflex::{
    Client, ExtractOptions, ExtractSchema, RouteOptions, Tier, extract, find_no_egress_sentinel,
    route_atom,
};

use crate::cli_io::read_text_arg;

/// Arguments for `decide extract --schema failure.v1|pr.v1`.
#[derive(Debug, Clone, Args)]
pub struct ExtractCmdArgs {
    /// Target extraction schema (`failure.v1` or `pr.v1`)
    #[arg(long)]
    pub schema: String,

    /// Input file path (reads stdin when neither --file nor --input is supplied)
    #[arg(long, conflicts_with = "input")]
    pub file: Option<PathBuf>,

    /// Inline text, @file, or '-' for stdin
    #[arg(long, conflicts_with = "file")]
    pub input: Option<String>,

    /// Explicit OpenRouter extraction model override (default: DECIDE_EXTRACT_MODEL or openai/gpt-6-luna)
    #[arg(long)]
    pub model: Option<String>,

    /// Explicit ZDR fallback model override (default: anthropic/claude-haiku-5.5)
    #[arg(long)]
    pub fallback_model: Option<String>,

    /// Request timeout override in milliseconds (default: 1500)
    #[arg(long)]
    pub timeout_ms: Option<u64>,

    /// Emit only the strictly validated schema `data` object
    #[arg(long)]
    pub data_only: bool,
}

/// Arguments for spawn-time `decide route`.
#[derive(Debug, Clone, Args)]
pub struct RouteCmdArgs {
    /// Atom/subagent brief text, @file, or '-' for stdin (defaults to stdin when omitted)
    #[arg(long)]
    pub brief: Option<String>,

    /// Subagent role name or alias from roles.json (e.g. api-builder, reviewer, scout)
    #[arg(long)]
    pub role: Option<String>,

    /// Target file or crate path touched by the brief (repeatable)
    #[arg(long = "path")]
    pub paths: Vec<String>,

    /// Optional requested starting tier (`low`, `medium`, `high`, `xhigh`; clamped upward only)
    #[arg(long)]
    pub tier: Option<String>,

    /// Path to route-manifest.json or playbook catalog JSON
    #[arg(long)]
    pub manifest: Option<PathBuf>,

    /// Directory of markdown playbooks (defaults to ~/.agents/playbooks)
    #[arg(long)]
    pub playbooks_dir: Option<PathBuf>,

    /// Path to roles.json floor specification (defaults to ~/.config/crew/roles.json)
    #[arg(long)]
    pub roles: Option<PathBuf>,

    /// Maximum number of playbooks to select (0..=2, default 2)
    #[arg(long)]
    pub max_playbooks: Option<usize>,

    /// Minimum relevance score (0..=3, default 1.5)
    #[arg(long)]
    pub min_score: Option<f64>,

    /// Explicit OpenRouter Decisions model override (default: DECIDE_ROUTE_MODEL or liquid/d1.3-ultra)
    #[arg(long)]
    pub model: Option<String>,

    /// Request timeout override in milliseconds (default: 600)
    #[arg(long)]
    pub timeout_ms: Option<u64>,
}

/// Execute `decide extract` and return its JSON output value.
pub fn run_extract(args: &ExtractCmdArgs, client: &Client) -> Result<Value, String> {
    let schema = ExtractSchema::from_str(&args.schema)?;
    let raw_input = load_extract_input(args)?;
    let opts = ExtractOptions {
        model: args.model.clone(),
        fallback_model: args.fallback_model.clone(),
        timeout_ms: args.timeout_ms,
        offline: false,
    };
    let result = extract(client, schema, &raw_input, &opts)?;
    if args.data_only {
        return serde_json::to_value(result.data)
            .map_err(|err| format!("failed to serialize extracted data JSON: {err}"));
    }
    serde_json::to_value(result)
        .map_err(|err| format!("failed to serialize extract result JSON: {err}"))
}

/// Execute `decide route` and return its `route.v1` JSON output value.
pub fn run_route(args: &RouteCmdArgs, client: &Client) -> Result<Value, String> {
    let brief = match args.brief.as_deref() {
        Some(spec) => read_text_arg(Some(spec))?,
        None => read_text_arg(Some("-"))?,
    };
    let requested_tier = match args.tier.as_deref() {
        Some(raw) => Some(Tier::from_str(raw)?),
        None => None,
    };
    let opts = RouteOptions {
        role: args.role.clone(),
        paths: args.paths.clone(),
        requested_tier,
        manifest_path: args
            .manifest
            .as_ref()
            .map(|p| expand_tilde(&p.to_string_lossy())),
        playbooks_dir: args
            .playbooks_dir
            .as_ref()
            .map(|p| expand_tilde(&p.to_string_lossy())),
        roles_path: args
            .roles
            .as_ref()
            .map(|p| expand_tilde(&p.to_string_lossy())),
        max_playbooks: args.max_playbooks,
        min_score: args.min_score,
        model: args.model.clone(),
        timeout_ms: args.timeout_ms,
        offline: false,
    };
    let result = route_atom(client, &brief, &opts)?;
    serde_json::to_value(result)
        .map_err(|err| format!("failed to serialize route result JSON: {err}"))
}

/// Detect a `.engram/no-egress` sentinel from `extract` file path hints.
pub fn extract_no_egress_sentinel(args: &ExtractCmdArgs) -> Option<PathBuf> {
    if let Some(file) = &args.file {
        let expanded = expand_tilde(&file.to_string_lossy());
        if let Some(found) = find_no_egress_sentinel(&expanded) {
            return Some(found);
        }
    }
    if let Some(input) = args.input.as_deref()
        && let Some(file_spec) = input.strip_prefix('@')
        && !file_spec.is_empty()
        && let Some(found) = find_no_egress_sentinel(&expand_tilde(file_spec))
    {
        return Some(found);
    }
    None
}

/// Detect a `.engram/no-egress` sentinel from `route` target path hints.
pub fn route_no_egress_sentinel(args: &RouteCmdArgs) -> Option<PathBuf> {
    for raw_path in &args.paths {
        let candidate = expand_tilde(raw_path);
        if candidate.exists()
            && let Some(found) = find_no_egress_sentinel(&candidate)
        {
            return Some(found);
        }
    }
    None
}

fn load_extract_input(args: &ExtractCmdArgs) -> Result<String, String> {
    if let Some(file) = &args.file {
        let path = expand_tilde(&file.to_string_lossy());
        if !path.is_file() {
            return Err(format!("extract input file not found: {}", path.display()));
        }
        return fs::read_to_string(&path)
            .map_err(|err| format!("failed to read extract file {}: {err}", path.display()));
    }
    match args.input.as_deref() {
        Some(spec) => read_text_arg(Some(spec)),
        None => read_text_arg(Some("-")),
    }
}
