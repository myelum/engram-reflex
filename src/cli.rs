//! Clap CLI definition, question flag parsing, and subcommand dispatch.

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::Value;

use engram_reflex::{
    Client, Config, DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DecisionRequest, Provider, Question,
    WorkflowOptions, check_ui, offline_env_reason_with_env, rerank_engram, review_risk,
    triage_memory,
};

use crate::cli_io::{load_boot_packet, load_diff_input, read_text_arg};
use crate::cli_v2::{
    ExtractCmdArgs, RouteCmdArgs, check_command_no_egress, run_extract, run_route,
};
use crate::cli_v21::{
    BatchPreflightCmdArgs, VisualCheckCmdArgs, run_batch_preflight, run_visual_check,
};

/// Lean System-1 calibrated decision CLI (OpenRouter + Gemini Decisions API).
#[derive(Debug, Parser)]
#[command(
    name = "decide",
    about = "Lean System-1 calibrated decision CLI (OpenRouter + Gemini Decisions API)."
)]
pub struct Cli {
    /// Path to config.json override
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Emit single-line compact JSON
    #[arg(long, global = true)]
    pub compact: bool,

    /// Disable all outbound HTTP requests (zero-egress mode)
    #[arg(long, global = true)]
    pub offline: bool,

    /// Explicitly opt into a custom DECIDE_BASE_URL gateway (uses DECIDE_CUSTOM_API_KEY)
    #[arg(long, global = true)]
    pub allow_custom_base_url: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProviderArg {
    Openrouter,
    Gemini,
}

impl From<ProviderArg> for Provider {
    fn from(value: ProviderArg) -> Self {
        match value {
            ProviderArg::Openrouter => Self::OpenRouter,
            ProviderArg::Gemini => Self::Gemini,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct RouteArgs {
    /// Explicit Decisions API provider override
    #[arg(long, value_enum)]
    pub provider: Option<ProviderArg>,

    /// Explicit model ID override
    #[arg(long)]
    pub model: Option<String>,

    /// Request timeout override in milliseconds
    #[arg(long)]
    pub timeout_ms: Option<u64>,
}

impl RouteArgs {
    fn to_workflow_options(&self, dry_run: bool) -> WorkflowOptions {
        WorkflowOptions {
            provider: self.provider.map(Provider::from),
            model: self.model.clone(),
            timeout_ms: self.timeout_ms,
            dry_run,
            offline: false,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Evaluate arbitrary noul/choice/score questions
    Ask {
        /// Inline text, @file, or '-' for stdin
        #[arg(long)]
        input: Option<String>,

        /// Local image/PDF/audio/video path
        #[arg(long)]
        media: Vec<PathBuf>,

        /// Binary question: id=question
        #[arg(long)]
        noul: Vec<String>,

        /// Choice question: id=opt1,opt2:question
        #[arg(long)]
        choice: Vec<String>,

        /// Score question: id=l1,l2:question
        #[arg(long)]
        score: Vec<String>,

        /// JSON object, @file, or '-' for stdin
        #[arg(long)]
        questions_json: Option<String>,

        #[command(flatten)]
        route: RouteArgs,
    },

    /// Rerank non-pinned Engram boot memories in one call
    RerankEngram {
        /// Project root for 'engram --read-only boot'
        #[arg(
            long,
            conflicts_with = "boot_json",
            required_unless_present = "boot_json"
        )]
        root: Option<String>,

        /// Path to boot JSON file or '-' for stdin
        #[arg(long, conflicts_with = "root", required_unless_present = "root")]
        boot_json: Option<String>,

        /// Task description to rank memories against
        #[arg(long)]
        task: String,

        /// Max tokens for engram boot
        #[arg(long, default_value_t = 8192)]
        max_tokens: usize,

        /// Max non-pinned memories to keep
        #[arg(long, default_value_t = 10)]
        top_k: usize,

        /// Minimum score (0..3)
        #[arg(long, default_value_t = 1.0)]
        min_score: f64,

        /// Preview batch stats without API call
        #[arg(long)]
        dry_run: bool,

        /// Emit only filtered boot JSON
        #[arg(long)]
        packet_only: bool,

        #[command(flatten)]
        route: RouteArgs,
    },

    /// Classify worth_remembering, kind, and secret_risk
    TriageMemory {
        /// Inline text, @file, or '-' for stdin
        #[arg(long)]
        input: String,

        #[command(flatten)]
        route: RouteArgs,
    },

    /// Score diff risk level, safety touch, and review tier
    ReviewRisk {
        /// Diff/summary text, @file, or '-' for stdin
        #[arg(long)]
        input: Option<String>,

        /// Git repository path (use with --base)
        #[arg(long)]
        repo: Option<String>,

        /// Git base ref for --repo diff
        #[arg(long, default_value = "HEAD")]
        base: String,

        #[command(flatten)]
        route: RouteArgs,
    },

    /// Evaluate a UI screenshot with Gemini multimodal checks
    CheckUi {
        /// Path to UI screenshot image
        #[arg(long)]
        image: PathBuf,

        /// Custom binary check: id=question
        #[arg(long)]
        check: Vec<String>,

        #[command(flatten)]
        route: RouteArgs,
    },

    /// Extract strict JSON (failure.v1 or pr.v1) via OpenRouter ZDR or offline Rust fallback
    Extract(ExtractCmdArgs),

    /// Spawn-time playbook (0..2), MCP profile, and tier router clamped by roles.json
    Route(RouteCmdArgs),

    /// Single-call batched boot rerank + spawn-time playbook/tier preflight
    BatchPreflight(BatchPreflightCmdArgs),

    /// Opt-in closed-world Gemini UI screenshot defect check (strict zero-egress block)
    VisualCheck(VisualCheckCmdArgs),
}

/// Run the parsed CLI against an optional pre-constructed `Client`.
///
/// Returns `Ok((payload, exit_code))` when a command produces a structured stdout payload, or
/// `Err(message)` when execution fails closed (callers must emit zero stdout and write the error
/// diagnostic to stderr).
pub fn execute_cli(cli: &Cli, injected_client: Option<&Client>) -> Result<(Value, i32), String> {
    let owned_client;
    let client = match injected_client {
        Some(c) => {
            if let Some(reason) = resolve_offline_reason(cli, false) {
                owned_client = c.clone().with_offline_reason(reason);
                &owned_client
            } else {
                c
            }
        }
        None => {
            let allow_custom = cli.allow_custom_base_url;
            let cfg = Config::load_with_env(cli.config.as_deref(), |name| {
                if allow_custom && name == DECIDE_ALLOW_CUSTOM_BASE_URL_ENV {
                    return Some("1".to_owned());
                }
                std::env::var(name).ok()
            })?;
            let cfg_offline = cfg.offline;
            let mut created = Client::new(cfg)?;
            if let Some(reason) = resolve_offline_reason(cli, cfg_offline) {
                created = created.with_offline_reason(reason);
            }
            owned_client = created;
            &owned_client
        }
    };

    let value = dispatch(&cli.command, client)?;
    let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(true);
    Ok((value, if ok { 0 } else { 1 }))
}

fn resolve_offline_reason(cli: &Cli, config_offline: bool) -> Option<String> {
    if cli.offline {
        return Some("offline mode enabled via --offline".to_owned());
    }
    if let Some(reason) = offline_env_reason_with_env(|name| std::env::var(name).ok()) {
        return Some(reason);
    }
    if let Some(reason) = check_command_no_egress(&cli.command).offline_reason() {
        return Some(reason);
    }
    if config_offline {
        return Some("offline mode enabled via config".to_owned());
    }
    None
}

#[cfg(test)]
fn detect_command_no_egress_sentinel(command: &Commands) -> Option<PathBuf> {
    check_command_no_egress(command).triggered_path()
}

fn dispatch(command: &Commands, client: &Client) -> Result<Value, String> {
    match command {
        Commands::Ask {
            input,
            media,
            noul,
            choice,
            score,
            questions_json,
            route,
        } => {
            let questions = build_ask_questions(questions_json.as_deref(), noul, choice, score)?;
            let text = read_text_arg(input.as_deref())?;
            let req = DecisionRequest {
                text,
                media_paths: media.clone(),
                questions,
                provider: route.provider.map(Provider::from),
                model: route.model.clone(),
                timeout_ms: route.timeout_ms,
            };
            to_json_value(client.decide(&req))
        }
        Commands::RerankEngram {
            root,
            boot_json,
            task,
            max_tokens,
            top_k,
            min_score,
            dry_run,
            packet_only,
            route,
        } => {
            let packet = load_boot_packet(root.as_deref(), boot_json.as_deref(), *max_tokens)?;
            let opts = route.to_workflow_options(*dry_run);
            let result = rerank_engram(client, &packet, task, *top_k, *min_score, &opts)?;
            if *packet_only && let Some(filtered) = result.packet() {
                return Ok(filtered.clone());
            }
            to_json_value(result)
        }
        Commands::TriageMemory { input, route } => {
            let text = read_text_arg(Some(input.as_str()))?;
            let opts = route.to_workflow_options(false);
            to_json_value(triage_memory(client, &text, &opts)?)
        }
        Commands::ReviewRisk {
            input,
            repo,
            base,
            route,
        } => {
            let diff = load_diff_input(input.as_deref(), repo.as_deref(), base)?;
            let opts = route.to_workflow_options(false);
            to_json_value(review_risk(client, &diff, &opts)?)
        }
        Commands::CheckUi {
            image,
            check,
            route,
        } => {
            let mut custom = BTreeMap::new();
            for spec in check {
                let (qid, prompt) = parse_kv_flag(spec, "--check")?;
                custom.insert(qid, prompt);
            }
            let checks_ref = if custom.is_empty() {
                None
            } else {
                Some(&custom)
            };
            let opts = route.to_workflow_options(false);
            to_json_value(check_ui(client, image, checks_ref, &opts)?)
        }
        Commands::Extract(args) => run_extract(args, client),
        Commands::Route(args) => run_route(args, client),
        Commands::BatchPreflight(args) => run_batch_preflight(args, client),
        Commands::VisualCheck(args) => run_visual_check(args, client),
    }
}

fn to_json_value<T: serde::Serialize>(value: T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|err| format!("failed to serialize result JSON: {err}"))
}

/// Parse `id=value` CLI specifications.
pub fn parse_kv_flag(spec: &str, flag_name: &str) -> Result<(String, String), String> {
    let Some((raw_id, raw_rest)) = spec.split_once('=') else {
        return Err(format!("{flag_name} expects 'id=question', got {spec:?}"));
    };
    let qid = raw_id.trim();
    let rest = raw_rest.trim();
    if qid.is_empty() || rest.is_empty() {
        return Err(format!(
            "{flag_name} expects non-empty 'id=question', got {spec:?}"
        ));
    }
    Ok((qid.to_owned(), rest.to_owned()))
}

/// Parse `id=item1,item2:question` for `--choice` and `--score`.
pub fn parse_list_question(
    spec: &str,
    flag_name: &str,
) -> Result<(String, Vec<String>, String), String> {
    let (qid, rest) = parse_kv_flag(spec, flag_name)?;
    let Some((raw_items, raw_prompt)) = rest.split_once(':') else {
        return Err(format!(
            "{flag_name} expects 'id=a,b:question', got {spec:?}"
        ));
    };
    let items: Vec<String> = raw_items
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    let prompt = raw_prompt.trim();
    if items.len() < 2 || prompt.is_empty() {
        return Err(format!(
            "{flag_name} requires at least 2 items and a question, got {spec:?}"
        ));
    }
    Ok((qid, items, prompt.to_owned()))
}

fn build_ask_questions(
    questions_json: Option<&str>,
    noul: &[String],
    choice: &[String],
    score: &[String],
) -> Result<BTreeMap<String, Question>, String> {
    let mut questions = BTreeMap::new();
    if let Some(raw_spec) = questions_json {
        let raw_json = read_text_arg(Some(raw_spec))?;
        let parsed: BTreeMap<String, Question> = serde_json::from_str(&raw_json)
            .map_err(|err| format!("invalid --questions-json: {err}"))?;
        questions.extend(parsed);
    }
    for spec in noul {
        let (qid, prompt) = parse_kv_flag(spec, "--noul")?;
        questions.insert(qid, Question::noul(prompt));
    }
    for spec in choice {
        let (qid, options, prompt) = parse_list_question(spec, "--choice")?;
        questions.insert(qid, Question::choice_options(prompt, options));
    }
    for spec in score {
        let (qid, levels, prompt) = parse_list_question(spec, "--score")?;
        questions.insert(qid, Question::score(prompt, levels));
    }
    if questions.is_empty() {
        return Err(
            "at least one question is required (--noul, --choice, --score, or --questions-json)"
                .to_owned(),
        );
    }
    Ok(questions)
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
