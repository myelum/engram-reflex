//! Spawn-time playbook, MCP profile, and model-tier router (`decide route`).
//!
//! Design invariants (D917, D918, D919, Architect Addendum):
//! - Executes strictly once at subagent/atom spawn (never mutates mid-session `tools[]`).
//! - Pinned strictly to `Provider::OpenRouter` `/api/alpha/decisions` (P2-12).
//! - Online: ONE batched `/api/alpha/decisions` request (`liquid/d1.3-ultra` with automatic
//!   429/5xx/transport failover to `perplexity/pplx-decider-v1.3:free`, shared `600ms` deadline):
//!   - Independent `score` (0–3) questions across candidate playbooks -> top `0..=2` above
//!     threshold (NEVER a single isolated `choice` softmax over playbooks).
//!   - `noul` (`P(YES) >= 0.90`) questions for `elevated_safety_risk` and `requires_winvm`.
//!   - Every requested answer (all scores + both safety `noul`s) must be present, right-typed,
//!     and finite in range; invalid/missing safety answers conservatively raise `"safety_unverified"`.
//! - Offline (`--offline`, `DECIDE_OFFLINE=1`, `.engram/no-egress`): zero sockets dialed;
//!   deterministic `<20ms` Rust BM25 + keyword/tag scorer.
//! - Fail-closed `roles.json` upward-only floor clamp: validates catalog/roles, evaluates
//!   conditional `when` entries, and never downgrades safety domains or elevated roles.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::client::Client;
use crate::config::Provider;
use crate::param_profiles::{
    DECIDE_ROUTE_MODEL_ENV, DEFAULT_ROUTE_FALLBACK_MODEL, DEFAULT_ROUTE_MODEL,
    resolve_env_model_with,
};
use crate::route_offline::{
    ClampContext, RolesCatalog, clamp_tier_upward, detect_deterministic_risk_flags, load_playbooks,
    load_roles_catalog, score_playbooks_offline, select_mcp_profile,
};
pub use crate::route_types::{
    PlaybookScore, PlaybookSpec, RouteBackend, RouteOptions, RouteResult, Tier,
};
use crate::types::{DecisionRequest, DecisionResponse, Question};
use crate::workflows::truncate_chars_owned;

/// Default online shared wall-clock deadline cap for spawn-time `decide route` (D917).
pub const DEFAULT_ROUTE_TIMEOUT_MS: u64 = 600;

/// Maximum raw brief bytes accepted by `decide route` before parsing (64 KiB, P2-9).
pub const MAX_ROUTE_BRIEF_BYTES: usize = 64 * 1024;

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

/// Route an atom/subagent brief once at spawn time into `0..=2` playbooks, MCP profile,
/// risk flags, and a `roles.json`-clamped tier (`route.v1`).
pub fn route_atom(
    client: &Client,
    brief: &str,
    opts: &RouteOptions,
) -> Result<RouteResult, String> {
    let started = Instant::now();
    if brief.len() > MAX_ROUTE_BRIEF_BYTES {
        return Err(format!(
            "route brief exceeds maximum size of {MAX_ROUTE_BRIEF_BYTES} bytes"
        ));
    }
    if brief.trim().is_empty() {
        return Err("route brief cannot be empty".to_owned());
    }
    let playbooks = load_playbooks(opts.manifest_path.as_deref(), opts.playbooks_dir.as_deref())?;
    let roles = load_roles_catalog(opts.roles_path.as_deref())?;
    route_with_catalogs(client, brief, &playbooks, &roles, opts, started)
}

/// Route an atom brief using pre-loaded playbook and role catalogs.
pub fn route_with_catalogs(
    client: &Client,
    brief: &str,
    playbooks: &[PlaybookSpec],
    roles: &RolesCatalog,
    opts: &RouteOptions,
    started: Instant,
) -> Result<RouteResult, String> {
    if brief.len() > MAX_ROUTE_BRIEF_BYTES {
        return Err(format!(
            "route brief exceeds maximum size of {MAX_ROUTE_BRIEF_BYTES} bytes"
        ));
    }
    if brief.trim().is_empty() {
        return Err("route brief cannot be empty".to_owned());
    }
    roles.validate()?;
    let max_k = opts
        .max_playbooks
        .unwrap_or(MAX_SELECTED_PLAYBOOKS)
        .min(MAX_SELECTED_PLAYBOOKS);
    let min_score = opts.min_score.unwrap_or(DEFAULT_ROUTE_MIN_SCORE);
    let is_offline = client.is_offline() || opts.offline;

    let risk_flags = detect_deterministic_risk_flags(brief, &opts.paths, opts.role.as_deref());

    // Validate role/catalog resolution up front (fail closed on unknown role/alias before any I/O).
    let _ = clamp_tier_upward(
        roles,
        &ClampContext {
            role: opts.role.as_deref(),
            requested_tier: opts.requested_tier,
            context: opts.context.as_deref(),
            brief,
            risk_flags: &risk_flags,
        },
    )?;

    // Zero-egress guard checked strictly BEFORE reading API keys, DNS, or dialing sockets.
    if is_offline {
        let scores = score_playbooks_offline(brief, &opts.paths, playbooks);
        return finalize_route(FinalizeInput {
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
        });
    }

    execute_online_route(OnlineRouteCtx {
        client,
        brief,
        playbooks,
        roles,
        opts,
        risk_flags,
        max_k,
        min_score,
        started,
    })
}

struct OnlineRouteCtx<'a> {
    client: &'a Client,
    brief: &'a str,
    playbooks: &'a [PlaybookSpec],
    roles: &'a RolesCatalog,
    opts: &'a RouteOptions,
    risk_flags: BTreeSet<String>,
    max_k: usize,
    min_score: f64,
    started: Instant,
}

fn execute_online_route(mut ctx: OnlineRouteCtx<'_>) -> Result<RouteResult, String> {
    let timeout_ms = ctx.opts.timeout_ms.unwrap_or(DEFAULT_ROUTE_TIMEOUT_MS);
    if timeout_ms == 0 {
        return Err("timeout_ms must be positive".to_owned());
    }
    let deadline = ctx.started + Duration::from_millis(timeout_ms);
    let primary_model = resolve_env_model_with(
        ctx.opts.model.as_deref(),
        DECIDE_ROUTE_MODEL_ENV,
        DEFAULT_ROUTE_MODEL,
        |name| std::env::var(name).ok(),
    );

    let req = build_batched_route_request(ctx.brief, ctx.playbooks, ctx.opts, timeout_ms);
    let outcome = ctx.client.decide_with_failover_deadline(
        &req,
        &primary_model,
        DEFAULT_ROUTE_FALLBACK_MODEL,
        deadline,
    );
    let resp = outcome.response;

    if resp.ok {
        match validate_and_parse_route_batch(ctx.playbooks, &resp) {
            Ok((scores, noul_flags)) => {
                ctx.risk_flags.extend(noul_flags);
                return finalize_route(FinalizeInput {
                    brief: ctx.brief,
                    opts: ctx.opts,
                    roles: ctx.roles,
                    scores,
                    risk_flags: ctx.risk_flags,
                    max_k: ctx.max_k,
                    min_score: ctx.min_score,
                    backend: RouteBackend::OpenrouterDecisions,
                    model: Some(resp.model),
                    fallback_used: outcome.failover_used,
                    offline: false,
                    latency_ms: elapsed_millis(ctx.started),
                    error: None,
                });
            }
            Err(validation_err) => {
                // Missing/invalid safety answers MUST NOT be interpreted as safe:
                // raise `safety_unverified` so the fail-closed floor clamps upward to High.
                ctx.risk_flags.insert("safety_unverified".to_owned());
                let scores = score_playbooks_offline(ctx.brief, &ctx.opts.paths, ctx.playbooks);
                return finalize_route(FinalizeInput {
                    brief: ctx.brief,
                    opts: ctx.opts,
                    roles: ctx.roles,
                    scores,
                    risk_flags: ctx.risk_flags,
                    max_k: ctx.max_k,
                    min_score: ctx.min_score,
                    backend: RouteBackend::OfflineRust,
                    model: None,
                    fallback_used: true,
                    offline: false,
                    latency_ms: elapsed_millis(ctx.started),
                    error: Some(validation_err),
                });
            }
        }
    }

    let err_msg = resp
        .error
        .unwrap_or_else(|| "online decisions routing failed".to_owned());
    // Any online failure (wire normalization error, wrong-type noul, missing answers,
    // HTTP error, or transport timeout) leaves safety evidence unverified: raise conservative floor.
    if !resp.offline {
        ctx.risk_flags.insert("safety_unverified".to_owned());
    }
    let scores = score_playbooks_offline(ctx.brief, &ctx.opts.paths, ctx.playbooks);
    finalize_route(FinalizeInput {
        brief: ctx.brief,
        opts: ctx.opts,
        roles: ctx.roles,
        scores,
        risk_flags: ctx.risk_flags,
        max_k: ctx.max_k,
        min_score: ctx.min_score,
        backend: RouteBackend::OfflineRust,
        model: None,
        fallback_used: true,
        offline: resp.offline,
        latency_ms: elapsed_millis(ctx.started),
        error: Some(err_msg),
    })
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
        // Pin explicitly to OpenRouter so a Gemini default provider can never intercept route (P2-12).
        provider: Some(Provider::OpenRouter),
        model: opts.model.clone(),
        timeout_ms: Some(timeout_ms),
    }
}

/// Strictly validate that every requested playbook score (`0.0..=3.0` finite) and BOTH safety
/// `noul` answers (`0.0..=1.0` finite) exist and have the expected type (P1-7).
fn validate_and_parse_route_batch(
    playbooks: &[PlaybookSpec],
    resp: &DecisionResponse,
) -> Result<(Vec<PlaybookScore>, Vec<String>), String> {
    let mut scores = Vec::with_capacity(playbooks.len());
    for (idx, pb) in playbooks.iter().enumerate() {
        let qid = format!("pb_{idx}");
        let ans = resp
            .answers
            .get(&qid)
            .ok_or_else(|| format!("incomplete route batch: missing score answer {qid}"))?;
        if ans.kind != "score" {
            return Err(format!(
                "invalid route batch: {qid} expected type 'score', got {:?}",
                ans.kind
            ));
        }
        let Some(score) = ans.as_score() else {
            return Err(format!("invalid route batch: {qid} missing numeric score"));
        };
        if !score.is_finite() || !(0.0..=3.0).contains(&score) {
            return Err(format!(
                "invalid route batch: {qid} score {score} outside finite 0..=3 range"
            ));
        }
        scores.push(PlaybookScore {
            id: pb.id.clone(),
            score: (score * 1000.0).round() / 1000.0,
        });
    }

    let mut noul_flags = Vec::new();
    for qid in ["elevated_safety_risk", "requires_winvm"] {
        let ans = resp
            .answers
            .get(qid)
            .ok_or_else(|| format!("incomplete route batch: missing safety answer {qid}"))?;
        if ans.kind != "noul" || ans.as_bool().is_none() {
            return Err(format!(
                "invalid route batch: {qid} expected type 'noul', got {:?}",
                ans.kind
            ));
        }
        let Some(p_yes) = ans.probabilities.get("true").copied() else {
            return Err(format!(
                "invalid route batch: {qid} missing 'true' probability"
            ));
        };
        if !p_yes.is_finite() || !(0.0..=1.0).contains(&p_yes) {
            return Err(format!(
                "invalid route batch: {qid} probability {p_yes} outside finite 0..=1 range"
            ));
        }
        if p_yes >= NOUL_RISK_THRESHOLD {
            noul_flags.push(qid.to_owned());
        }
    }

    Ok((scores, noul_flags))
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

fn finalize_route(input: FinalizeInput<'_>) -> Result<RouteResult, String> {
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
        &ClampContext {
            role: input.opts.role.as_deref(),
            requested_tier: input.opts.requested_tier,
            context: input.opts.context.as_deref(),
            brief: input.brief,
            risk_flags: &input.risk_flags,
        },
    )?;
    let mcp_profile =
        select_mcp_profile(input.brief, input.opts.role.as_deref(), &input.risk_flags);

    Ok(RouteResult {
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
    })
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
