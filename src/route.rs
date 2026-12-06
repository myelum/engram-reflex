//! Spawn-time playbook, MCP profile, and model-tier router (`decide route`).
//!
//! Design invariants (D917, D918, D919, Architect Addendum):
//! - Executes strictly once at subagent/atom spawn (never mutates mid-session `tools[]`).
//! - Online: sends ONE batched `/api/alpha/decisions` request (`liquid/d1.3-ultra` with
//!   automatic 429/timeout failover to `perplexity/pplx-decider-v1.3:free`, `<600ms` cap):
//!   - Independent `score` (0–3) questions across candidate playbooks -> top `0..=2` above
//!     threshold (NEVER a single isolated `choice` softmax over playbooks).
//!   - `noul` (`P(YES) >= 0.90`) questions for `elevated_safety_risk` and `requires_winvm`,
//!     applied strictly upward-only.
//! - Offline (`--offline`, `DECIDE_OFFLINE=1`, `.engram/no-egress`): zero sockets dialed;
//!   deterministic `<20ms` Rust BM25 + keyword/tag scorer.
//! - Fail-closed `roles.json` upward-only floor clamp: `security`, `data-safety`, `windows`,
//!   `navo-fs`, `unsafe-ffi`, and high-safety roles clamp `recommended_tier` upward and
//!   NEVER downgrade.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::client::Client;
use crate::param_profiles::{
    DECIDE_ROUTE_MODEL_ENV, DEFAULT_ROUTE_FALLBACK_MODEL, DEFAULT_ROUTE_MODEL,
    resolve_env_model_with,
};
use crate::route_offline::{
    RolesCatalog, clamp_tier_upward, detect_deterministic_risk_flags, load_playbooks,
    load_roles_catalog, score_playbooks_offline, select_mcp_profile,
};
use crate::types::{DecisionRequest, DecisionResponse, Question};
use crate::workflows::truncate_chars_owned;

/// Default online timeout cap for spawn-time `decide route` (D917).
pub const DEFAULT_ROUTE_TIMEOUT_MS: u64 = 600;

/// Maximum playbooks selected at spawn time (D918: strictly `0..=2`).
pub const MAX_SELECTED_PLAYBOOKS: usize = 2;

/// Default minimum score (`0..=3`) for a playbook to be selected.
pub const DEFAULT_ROUTE_MIN_SCORE: f64 = 1.5;

/// Calibrated `noul` `P(YES)` threshold required to raise risk flags (Architect Addendum).
pub const NOUL_RISK_THRESHOLD: f64 = 0.90;

const MAX_BRIEF_CHARS: usize = 4_000;
const MAX_PLAYBOOK_DESC_CHARS: usize = 240;

const PLAYBOOK_SCORE_RUBRIC: [&str; 4] = [
    "0: irrelevant to this task brief",
    "1: tangential or unnecessary for this brief",
    "2: directly helpful playbook for this brief",
    "3: essential playbook directly matching this brief's core risk or workflow",
];

/// Ordered effort / capability tier (strictly monotonic for upward-only clamping).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Low,
    Medium,
    High,
    XHigh,
}

impl Tier {
    /// Wire string representation (`"low"`, `"medium"`, `"high"`, `"xhigh"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
        }
    }

    /// Case-insensitive parser returning `Option<Tier>`.
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "xhigh" | "extra-high" | "extra_high" => Some(Self::XHigh),
            _ => None,
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Tier {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s).ok_or_else(|| {
            format!("invalid tier {s:?}; expected 'low', 'medium', 'high', or 'xhigh'")
        })
    }
}

/// Candidate playbook descriptor loaded from `route-manifest.json`, directory, or built-ins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookSpec {
    pub id: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub globs: Vec<String>,
}

/// Per-playbook relevance score (`0.0..=3.0`) emitted for observability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlaybookScore {
    pub id: String,
    pub score: f64,
}

/// Execution backend that produced a `RouteResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteBackend {
    OpenrouterDecisions,
    OfflineRust,
}

/// Runtime options for `route_atom`.
#[derive(Debug, Clone, Default)]
pub struct RouteOptions {
    pub role: Option<String>,
    pub paths: Vec<String>,
    pub requested_tier: Option<Tier>,
    pub manifest_path: Option<PathBuf>,
    pub playbooks_dir: Option<PathBuf>,
    pub roles_path: Option<PathBuf>,
    pub max_playbooks: Option<usize>,
    pub min_score: Option<f64>,
    pub model: Option<String>,
    pub timeout_ms: Option<u64>,
    pub offline: bool,
}

/// Typed `route.v1` spawn-time routing decision emitted by `decide route`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteResult {
    pub ok: bool,
    pub schema: String,
    pub selected_playbooks: Vec<String>,
    pub mcp_profile: String,
    pub recommended_tier: Tier,
    pub risk_flags: Vec<String>,
    pub floor_applied: bool,
    pub backend: RouteBackend,
    pub model: Option<String>,
    pub fallback_used: bool,
    pub offline: bool,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub playbook_scores: Option<Vec<PlaybookScore>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Route an atom/subagent brief once at spawn time into `0..=2` playbooks, MCP profile,
/// risk flags, and a `roles.json`-clamped tier (`route.v1`).
pub fn route_atom(
    client: &Client,
    brief: &str,
    opts: &RouteOptions,
) -> Result<RouteResult, String> {
    let started = Instant::now();
    if brief.trim().is_empty() {
        return Err("route brief cannot be empty".to_owned());
    }
    let playbooks = load_playbooks(opts.manifest_path.as_deref(), opts.playbooks_dir.as_deref())?;
    let roles = load_roles_catalog(opts.roles_path.as_deref())?;
    route_with_catalogs(client, brief, &playbooks, &roles, opts, started)
}

/// Route an atom brief using pre-loaded playbook and role catalogs (ideal for library callers/tests).
pub fn route_with_catalogs(
    client: &Client,
    brief: &str,
    playbooks: &[PlaybookSpec],
    roles: &RolesCatalog,
    opts: &RouteOptions,
    started: Instant,
) -> Result<RouteResult, String> {
    if brief.trim().is_empty() {
        return Err("route brief cannot be empty".to_owned());
    }
    let max_k = opts
        .max_playbooks
        .unwrap_or(MAX_SELECTED_PLAYBOOKS)
        .min(MAX_SELECTED_PLAYBOOKS);
    let min_score = opts.min_score.unwrap_or(DEFAULT_ROUTE_MIN_SCORE);
    let is_offline = client.is_offline() || opts.offline;

    let mut risk_flags = detect_deterministic_risk_flags(brief, &opts.paths, opts.role.as_deref());

    // Zero-egress guard checked strictly BEFORE reading API keys, DNS, or dialing sockets.
    if is_offline {
        let scores = score_playbooks_offline(brief, &opts.paths, playbooks);
        return Ok(finalize_route(FinalizeInput {
            brief,
            opts,
            roles,
            scores,
            risk_flags,
            max_k,
            min_score,
            backend: RouteBackend::OfflineRust,
            model: None,
            fallback_used: false,
            offline: true,
            latency_ms: elapsed_millis(started),
            error: None,
        }));
    }

    let timeout_ms = opts.timeout_ms.unwrap_or(DEFAULT_ROUTE_TIMEOUT_MS);
    if timeout_ms == 0 {
        return Err("timeout_ms must be positive".to_owned());
    }
    let primary_model = resolve_env_model_with(
        opts.model.as_deref(),
        DECIDE_ROUTE_MODEL_ENV,
        DEFAULT_ROUTE_MODEL,
        |name| std::env::var(name).ok(),
    );

    let req = build_batched_route_request(brief, playbooks, opts, timeout_ms);
    let resp = client.decide_with_failover(&req, &primary_model, DEFAULT_ROUTE_FALLBACK_MODEL);

    if resp.ok
        && let Some(scores) = parse_batched_scores(playbooks, &resp)
    {
        apply_noul_risk_flags(&resp, &mut risk_flags);
        let used_failover = opts.model.is_none() && resp.model != primary_model;
        return Ok(finalize_route(FinalizeInput {
            brief,
            opts,
            roles,
            scores,
            risk_flags,
            max_k,
            min_score,
            backend: RouteBackend::OpenrouterDecisions,
            model: Some(resp.model),
            fallback_used: used_failover,
            offline: false,
            latency_ms: elapsed_millis(started),
            error: None,
        }));
    }

    let err_msg = resp
        .error
        .unwrap_or_else(|| "incomplete batched decisions response".to_owned());
    let scores = score_playbooks_offline(brief, &opts.paths, playbooks);
    Ok(finalize_route(FinalizeInput {
        brief,
        opts,
        roles,
        scores,
        risk_flags,
        max_k,
        min_score,
        backend: RouteBackend::OfflineRust,
        model: None,
        fallback_used: true,
        offline: resp.offline,
        latency_ms: elapsed_millis(started),
        error: Some(err_msg),
    }))
}

fn build_batched_route_request(
    brief: &str,
    playbooks: &[PlaybookSpec],
    opts: &RouteOptions,
    timeout_ms: u64,
) -> DecisionRequest {
    let (bounded_brief, _) = truncate_chars_owned(brief.trim(), MAX_BRIEF_CHARS);
    let mut lines = Vec::with_capacity(playbooks.len() + 6);
    lines.push(format!("Task brief:\n{bounded_brief}"));
    if let Some(role) = opts.role.as_deref().filter(|r| !r.trim().is_empty()) {
        lines.push(format!("Requested role: {}", role.trim()));
    }
    if !opts.paths.is_empty() {
        lines.push(format!("Target paths: {}", opts.paths.join(", ")));
    }
    lines.push(String::new());
    lines.push("Candidate playbooks:".to_owned());

    let mut questions = BTreeMap::new();
    for (idx, pb) in playbooks.iter().enumerate() {
        let (desc, _) = truncate_chars_owned(pb.description.trim(), MAX_PLAYBOOK_DESC_CHARS);
        let tags = if pb.tags.is_empty() {
            String::new()
        } else {
            format!(" [tags: {}]", pb.tags.join(", "))
        };
        lines.push(format!("[pb_{idx}] id={} | {desc}{tags}", pb.id));
        questions.insert(
            format!("pb_{idx}"),
            Question::score(
                format!(
                    "Rate how relevant playbook [pb_{idx}] ({}) is to executing the Task brief above. \
                     Score 0 for trivial edits or unrelated domains; score 2-3 only when this playbook \
                     directly addresses a core risk, boundary, or verification need in the brief.",
                    pb.id
                ),
                PLAYBOOK_SCORE_RUBRIC,
            ),
        );
    }

    questions.insert(
        "elevated_safety_risk".to_owned(),
        Question::noul(
            "Does this task touch security boundaries, credentials/secrets, data-safety, \
             filesystem durability/locking, unsafe FFI, or CI security gates requiring high-tier review?",
        ),
    );
    questions.insert(
        "requires_winvm".to_owned(),
        Question::noul(
            "Does this task modify Windows-specific code, NTFS/Win32 APIs, or require verification \
             inside the Windows VM?",
        ),
    );

    DecisionRequest {
        text: lines.join("\n"),
        questions,
        media_paths: Vec::new(),
        provider: None,
        model: opts.model.clone(),
        timeout_ms: Some(timeout_ms),
    }
}

fn parse_batched_scores(
    playbooks: &[PlaybookSpec],
    resp: &DecisionResponse,
) -> Option<Vec<PlaybookScore>> {
    let mut scores = Vec::with_capacity(playbooks.len());
    for (idx, pb) in playbooks.iter().enumerate() {
        let qid = format!("pb_{idx}");
        let score = resp.answers.get(&qid).and_then(|ans| ans.as_score())?;
        scores.push(PlaybookScore {
            id: pb.id.clone(),
            score: (score * 1000.0).round() / 1000.0,
        });
    }
    Some(scores)
}

fn apply_noul_risk_flags(resp: &DecisionResponse, risk_flags: &mut BTreeSet<String>) {
    for qid in ["elevated_safety_risk", "requires_winvm"] {
        let p_yes = resp
            .answers
            .get(qid)
            .and_then(|ans| ans.probabilities.get("true").copied())
            .unwrap_or(0.0);
        if p_yes >= NOUL_RISK_THRESHOLD {
            risk_flags.insert(qid.to_owned());
        }
    }
}

struct FinalizeInput<'a> {
    brief: &'a str,
    opts: &'a RouteOptions,
    roles: &'a RolesCatalog,
    scores: Vec<PlaybookScore>,
    risk_flags: BTreeSet<String>,
    max_k: usize,
    min_score: f64,
    backend: RouteBackend,
    model: Option<String>,
    fallback_used: bool,
    offline: bool,
    latency_ms: u64,
    error: Option<String>,
}

fn finalize_route(input: FinalizeInput<'_>) -> RouteResult {
    let mut ranked = input.scores;
    ranked.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));

    let selected_playbooks: Vec<String> = ranked
        .iter()
        .filter(|item| item.score >= input.min_score)
        .take(input.max_k)
        .map(|item| item.id.clone())
        .collect();

    let (recommended_tier, floor_applied) = clamp_tier_upward(
        input.roles,
        input.opts.role.as_deref(),
        input.opts.requested_tier,
        &input.risk_flags,
    );
    let mcp_profile =
        select_mcp_profile(input.brief, input.opts.role.as_deref(), &input.risk_flags);

    RouteResult {
        ok: true,
        schema: "route.v1".to_owned(),
        selected_playbooks,
        mcp_profile,
        recommended_tier,
        risk_flags: input.risk_flags.into_iter().collect(),
        floor_applied,
        backend: input.backend,
        model: input.model,
        fallback_used: input.fallback_used,
        offline: input.offline,
        latency_ms: input.latency_ms,
        playbook_scores: Some(ranked),
        error: input.error,
    }
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
