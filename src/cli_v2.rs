//! CLI argument definitions, bounded input loading, and sentinel path collection
//! for ELR v2.0 subcommands (`extract` and `route`) and all command inputs.

use std::path::PathBuf;
use std::str::FromStr as _;

use clap::Args;
use serde_json::Value;

use engram_reflex::secret::{expand_tilde, expand_tilde_path};
use engram_reflex::{
    Client, ExtractOptions, ExtractSchema, MAX_EXTRACT_RAW_BYTES, MAX_ROUTE_BRIEF_BYTES,
    RouteOptions, SentinelCheck, Tier, check_no_egress_sentinel, extract, route_atom,
};

use crate::cli::Commands;
use crate::cli_io::{read_bounded_file, read_text_arg_bounded};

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

    /// Explicitly opt into trusted `engram-lens ci-slice` (`ir.v1`) Stage-0 pass-through mode
    #[arg(long, visible_alias = "stage0")]
    pub from_ci_slice: bool,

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

    /// Optional explicit trusted context for conditional `when` pool rules (e.g. `cross`, `plan`)
    #[arg(long)]
    pub context: Option<String>,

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
        from_ci_slice: args.from_ci_slice,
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
        Some(spec) => read_text_arg_bounded(Some(spec), MAX_ROUTE_BRIEF_BYTES, "route brief")?,
        None => read_text_arg_bounded(Some("-"), MAX_ROUTE_BRIEF_BYTES, "route brief")?,
    };
    let requested_tier = match args.tier.as_deref() {
        Some(raw) => Some(Tier::from_str(raw)?),
        None => None,
    };
    let opts = RouteOptions {
        role: args.role.clone(),
        context: args.context.clone(),
        paths: args.paths.clone(),
        requested_tier,
        manifest_path: args.manifest.as_deref().map(expand_tilde_path),
        playbooks_dir: args.playbooks_dir.as_deref().map(expand_tilde_path),
        roles_path: args.roles.as_deref().map(expand_tilde_path),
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

/// Inspect EVERY file/repo input path of `command` PLUS the working directory for
/// `.engram/no-egress` (lexical + canonical ancestry, fail-closed on FS errors).
pub fn check_command_no_egress(command: &Commands) -> SentinelCheck {
    for path in collect_command_input_paths(command) {
        let res = check_no_egress_sentinel(&path);
        if res != SentinelCheck::Clear {
            return res;
        }
    }
    match std::env::current_dir() {
        Ok(cwd) => check_no_egress_sentinel(&cwd),
        Err(err) => SentinelCheck::Indeterminate {
            path: PathBuf::from("."),
            reason: format!("failed to read current_dir: {err}"),
        },
    }
}

fn collect_command_input_paths(command: &Commands) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    match command {
        Commands::Ask {
            input,
            media,
            questions_json,
            ..
        } => {
            push_at_file(&mut paths, input.as_deref());
            push_at_file(&mut paths, questions_json.as_deref());
            for m in media {
                paths.push(expand_tilde_path(m));
            }
        }
        Commands::RerankEngram {
            root, boot_json, ..
        } => {
            if let Some(r) = root {
                paths.push(expand_tilde(r));
            }
            if let Some(b) = boot_json
                && b != "-"
            {
                paths.push(expand_tilde(b));
            }
        }
        Commands::TriageMemory { input, .. } => {
            push_at_file(&mut paths, Some(input.as_str()));
        }
        Commands::ReviewRisk { input, repo, .. } => {
            push_at_file(&mut paths, input.as_deref());
            if let Some(r) = repo {
                paths.push(expand_tilde(r));
            }
        }
        Commands::CheckUi { image, .. } => {
            paths.push(expand_tilde_path(image));
        }
        Commands::Extract(args) => {
            if let Some(file) = &args.file {
                paths.push(expand_tilde_path(file));
            }
            push_at_file(&mut paths, args.input.as_deref());
        }
        Commands::Route(args) => {
            push_at_file(&mut paths, args.brief.as_deref());
            for raw_path in &args.paths {
                // Include nonexistent target paths so their existing ancestors are checked!
                paths.push(expand_tilde(raw_path));
            }
            if let Some(m) = &args.manifest {
                paths.push(expand_tilde_path(m));
            }
            if let Some(d) = &args.playbooks_dir {
                paths.push(expand_tilde_path(d));
            }
            if let Some(r) = &args.roles {
                paths.push(expand_tilde_path(r));
            }
        }
        Commands::BatchPreflight(args) => {
            if let Some(b) = &args.boot_json
                && b != "-"
            {
                paths.push(expand_tilde(b));
            }
            push_at_file(&mut paths, args.brief.as_deref());
            for raw_path in &args.paths {
                paths.push(expand_tilde(raw_path));
            }
            if let Some(r) = &args.roles {
                paths.push(expand_tilde_path(r));
            }
            if let Some(d) = &args.playbooks_dir {
                paths.push(expand_tilde_path(d));
            }
            if let Some(m) = &args.manifest {
                paths.push(expand_tilde_path(m));
            }
        }
        Commands::VisualCheck(args) => {
            paths.push(expand_tilde_path(&args.image));
        }
    }
    paths
}

fn push_at_file(paths: &mut Vec<PathBuf>, spec: Option<&str>) {
    if let Some(raw) = spec
        && let Some(file_spec) = raw.strip_prefix('@')
        && !file_spec.is_empty()
    {
        paths.push(expand_tilde(file_spec));
    }
}

fn load_extract_input(args: &ExtractCmdArgs) -> Result<String, String> {
    if let Some(file) = &args.file {
        let path = expand_tilde_path(file);
        return read_bounded_file(&path, MAX_EXTRACT_RAW_BYTES, "extract input");
    }
    match args.input.as_deref() {
        Some(spec) => read_text_arg_bounded(Some(spec), MAX_EXTRACT_RAW_BYTES, "extract input"),
        None => read_text_arg_bounded(Some("-"), MAX_EXTRACT_RAW_BYTES, "extract input"),
    }
}
