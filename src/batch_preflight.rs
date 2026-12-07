//! Single-call batched spawn-time preflight (`decide batch-preflight`).
//!
//! Combines Engram boot memory reranking (`m_*` `score` questions) and spawn-time
//! playbook/safety routing (`pb_*` `score` + `elevated_safety_risk`/`requires_winvm`
//! `noul` questions) into **exactly ONE** `Provider::OpenRouter` Decisions API call
//! (`liquid/d1.3-ultra` -> `perplexity/pplx-decider-v1.3:free`, shared 600ms deadline),
//! with deterministic zero-egress offline fallback and fail-closed `roles.json` upward
//! tier clamping.

use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, Instant};

use serde_json::Value;

pub use crate::batch_preflight_types::{
    BATCH_PREFLIGHT_SCHEMA, BatchPreflightOptions, BatchPreflightResult, BatchRerankSection,
    BatchRerankStats, BatchRouteSection, DEFAULT_BATCH_RERANK_MIN_SCORE, DEFAULT_BATCH_TIMEOUT_MS,
    DEFAULT_BATCH_TOP_K,
};
use crate::batch_preflight_types::{
    build_combined_request, build_filtered_rerank, parse_route_answers, rerank_preserve_all,
};
use crate::client::Client;
use crate::envelope::{is_protected_memory, validate_engram_envelope};
use crate::param_profiles::{
    DECIDE_ROUTE_MODEL_ENV, DEFAULT_ROUTE_FALLBACK_MODEL, DEFAULT_ROUTE_MODEL,
    resolve_env_model_with,
};
use crate::route::{
    DEFAULT_ROUTE_MIN_SCORE, MAX_ROUTE_BRIEF_BYTES, MAX_SELECTED_PLAYBOOKS, PlaybookScore,
    PlaybookSpec, RouteBackend,
};
use crate::route_catalog::{
    check_route_options_no_egress, load_playbooks_checked, load_roles_checked,
};
use crate::route_offline::{
    ClampContext, RolesCatalog, clamp_tier_upward, detect_deterministic_risk_flags,
    score_playbooks_offline, select_mcp_profile,
};
use crate::secret::scrub_home_paths;
use crate::types::DecisionResponse;

/// Execute batched boot rerank + spawn-time route in a single OpenRouter call (or offline).
pub fn batch_preflight(
    client: &Client,
    boot_json: &Value,
    brief: &str,
    opts: &BatchPreflightOptions,
) -> Result<BatchPreflightResult, String> {
    let started = Instant::now();
    batch_preflight_inner(client, boot_json, brief, opts, started)
        .map_err(|err| scrub_home_paths(&err))
}

fn batch_preflight_inner(
    client: &Client,
    boot_json: &Value,
    brief: &str,
    opts: &BatchPreflightOptions,
    started: Instant,
) -> Result<BatchPreflightResult, String> {
    validate_inputs(brief, opts)?;
    let loaded_pb =
        load_playbooks_checked(opts.manifest_path.as_deref(), opts.playbooks_dir.as_deref())?;
    let roles = load_roles_checked(opts.roles_path.as_deref())?;
    let mut effective_opts = opts.clone();
    if loaded_pb.offline_reason.is_some() || !roles.is_egress_allowed() {
        effective_opts.offline = true;
    }
    batch_preflight_with_catalogs(
        client,
        boot_json,
        brief,
        &loaded_pb.playbooks,
        &roles,
        &effective_opts,
        started,
    )
}

/// Execute batched preflight using pre-loaded playbook and role catalogs.
pub fn batch_preflight_with_catalogs(
    client: &Client,
    boot_json: &Value,
    brief: &str,
    playbooks: &[PlaybookSpec],
    roles: &RolesCatalog,
    opts: &BatchPreflightOptions,
    started: Instant,
) -> Result<BatchPreflightResult, String> {
    batch_preflight_with_catalogs_inner(client, boot_json, brief, playbooks, roles, opts, started)
        .map_err(|err| scrub_home_paths(&err))
}

fn batch_preflight_with_catalogs_inner(
    client: &Client,
    boot_json: &Value,
    brief: &str,
    playbooks: &[PlaybookSpec],
    roles: &RolesCatalog,
    opts: &BatchPreflightOptions,
    started: Instant,
) -> Result<BatchPreflightResult, String> {
    validate_inputs(brief, opts)?;
    roles.validate()?;
    let (protected, candidates): (Vec<Value>, Vec<Value>) = validate_engram_envelope(boot_json)?
        .into_iter()
        .partition(is_protected_memory);

    let route_opts = opts.to_route_options();
    let risk_flags = detect_deterministic_risk_flags(brief, &opts.paths, opts.role.as_deref());

    // Fail closed on unknown role/alias before any network or key I/O.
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

    let catalog_offline =
        playbooks.iter().any(|pb| !pb.is_egress_allowed()) || !roles.is_egress_allowed();
    let is_offline = client.is_offline()
        || opts.offline
        || catalog_offline
        || check_route_options_no_egress(&route_opts).is_some();

    let ctx = BatchCtx {
        client,
        boot_json,
        protected,
        candidates,
        brief,
        playbooks,
        roles,
        opts,
        risk_flags,
        started,
    };

    // Zero-egress guard checked strictly BEFORE reading API keys, DNS, or dialing sockets.
    if is_offline {
        return finalize_offline(&ctx, false, true, 0, None);
    }
    execute_online_batch(ctx)
}

struct BatchCtx<'a> {
    client: &'a Client,
    boot_json: &'a Value,
    protected: Vec<Value>,
    candidates: Vec<Value>,
    brief: &'a str,
    playbooks: &'a [PlaybookSpec],
    roles: &'a RolesCatalog,
    opts: &'a BatchPreflightOptions,
    risk_flags: BTreeSet<String>,
    started: Instant,
}

fn validate_inputs(brief: &str, opts: &BatchPreflightOptions) -> Result<(), String> {
    if brief.len() > MAX_ROUTE_BRIEF_BYTES {
        return Err(format!(
            "brief exceeds maximum size of {MAX_ROUTE_BRIEF_BYTES} bytes"
        ));
    }
    if brief.trim().is_empty() {
        return Err("brief cannot be empty".to_owned());
    }
    if let Some(score) = opts.min_score
        && (!score.is_finite() || !(0.0..=3.0).contains(&score))
    {
        return Err("min_score must be a finite number between 0.0 and 3.0".to_owned());
    }
    if opts.timeout_ms == Some(0) {
        return Err("timeout_ms must be positive".to_owned());
    }
    Ok(())
}

fn execute_online_batch(mut ctx: BatchCtx<'_>) -> Result<BatchPreflightResult, String> {
    let timeout_ms = ctx.opts.timeout_ms.unwrap_or(DEFAULT_BATCH_TIMEOUT_MS);
    let deadline = ctx.started + Duration::from_millis(timeout_ms);
    let primary_model = resolve_env_model_with(
        ctx.opts.model.as_deref(),
        DECIDE_ROUTE_MODEL_ENV,
        DEFAULT_ROUTE_MODEL,
        |name| std::env::var(name).ok(),
    );

    let req = build_combined_request(
        ctx.brief,
        &ctx.candidates,
        ctx.playbooks,
        ctx.opts,
        timeout_ms,
    );
    let outcome = ctx.client.decide_with_failover_deadline(
        &req,
        &primary_model,
        DEFAULT_ROUTE_FALLBACK_MODEL,
        deadline,
    );
    let resp = outcome.response;
    let http_requests = outcome.attempts;

    if !resp.ok {
        let err_msg = resp
            .error
            .unwrap_or_else(|| "online batch preflight failed".to_owned());
        if !resp.offline {
            ctx.risk_flags.insert("safety_unverified".to_owned());
        }
        return finalize_offline(&ctx, true, resp.offline, http_requests, Some(err_msg));
    }

    let mut fallback_used = outcome.failover_used;
    let mut errors: Vec<String> = Vec::new();
    let mut backend = RouteBackend::OpenrouterDecisions;

    let route_scores = match parse_route_answers(ctx.playbooks, &resp) {
        Ok((scores, noul_flags)) => {
            ctx.risk_flags.extend(noul_flags);
            scores
        }
        Err(err) => {
            ctx.risk_flags.insert("safety_unverified".to_owned());
            fallback_used = true;
            backend = RouteBackend::OfflineRust;
            errors.push(err);
            score_playbooks_offline(ctx.brief, &ctx.opts.paths, ctx.playbooks)
        }
    };

    let rerank = match apply_rerank_answers(&ctx, &resp) {
        Ok(section) => section,
        Err(err) => {
            fallback_used = true;
            errors.push(err);
            rerank_preserve_all(
                ctx.boot_json,
                ctx.protected.len(),
                ctx.candidates.len(),
                true,
            )
        }
    };

    let route = build_route_section(&ctx, route_scores)?;
    let error = (!errors.is_empty()).then(|| scrub_home_paths(&errors.join("; ")));
    Ok(BatchPreflightResult {
        ok: true,
        schema: BATCH_PREFLIGHT_SCHEMA.to_owned(),
        backend,
        model: Some(resp.model),
        fallback_used,
        offline: false,
        latency_ms: elapsed_millis(ctx.started),
        http_requests,
        rerank,
        route,
        error,
    })
}

fn finalize_offline(
    ctx: &BatchCtx<'_>,
    fallback_used: bool,
    offline: bool,
    http_requests: u8,
    error: Option<String>,
) -> Result<BatchPreflightResult, String> {
    let scores = score_playbooks_offline(ctx.brief, &ctx.opts.paths, ctx.playbooks);
    let route = build_route_section(ctx, scores)?;
    let rerank = rerank_preserve_all(
        ctx.boot_json,
        ctx.protected.len(),
        ctx.candidates.len(),
        fallback_used,
    );
    Ok(BatchPreflightResult {
        ok: true,
        schema: BATCH_PREFLIGHT_SCHEMA.to_owned(),
        backend: RouteBackend::OfflineRust,
        model: None,
        fallback_used,
        offline,
        latency_ms: elapsed_millis(ctx.started),
        http_requests,
        rerank,
        route,
        error: error.map(|msg| scrub_home_paths(&msg)),
    })
}

fn apply_rerank_answers(
    ctx: &BatchCtx<'_>,
    resp: &DecisionResponse,
) -> Result<BatchRerankSection, String> {
    if ctx.candidates.is_empty() {
        let mut section = rerank_preserve_all(ctx.boot_json, ctx.protected.len(), 0, false);
        section.stats.kept_scores = Some(Vec::new());
        section.stats.dropped_scores = Some(Vec::new());
        return Ok(section);
    }

    let mut scored: Vec<(f64, f64, usize, &Value)> = Vec::with_capacity(ctx.candidates.len());
    for (idx, item) in ctx.candidates.iter().enumerate() {
        let qid = format!("m_{idx}");
        let ans = resp
            .answers
            .get(&qid)
            .ok_or_else(|| format!("incomplete batch rerank: missing answer {qid}"))?;
        if ans.kind != "score" {
            return Err(format!(
                "invalid batch rerank: {qid} unexpected answer type"
            ));
        }
        let Some(score) = ans.as_score() else {
            return Err(format!("invalid batch rerank: {qid} missing numeric score"));
        };
        if !score.is_finite() || !(0.0..=3.0).contains(&score) {
            return Err(format!(
                "invalid batch rerank: {qid} score outside 0..=3 range"
            ));
        }
        let heat = item.get("heat").and_then(Value::as_f64).unwrap_or(0.0);
        scored.push((score, heat, idx, item));
    }

    scored.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let rerank_min = ctx.opts.min_score.unwrap_or(DEFAULT_BATCH_RERANK_MIN_SCORE);
    let min_cand = ctx
        .opts
        .min_hot
        .unwrap_or(0)
        .saturating_sub(ctx.protected.len());
    let top_k = ctx.opts.top_k.unwrap_or(DEFAULT_BATCH_TOP_K).max(min_cand);

    let mut kept_rows: Vec<_> = scored
        .iter()
        .copied()
        .filter(|r| r.0 >= rerank_min)
        .take(top_k)
        .collect();
    if kept_rows.len() < min_cand {
        let already: HashSet<usize> = kept_rows.iter().map(|r| r.2).collect();
        for row in &scored {
            if kept_rows.len() >= min_cand {
                break;
            }
            if !already.contains(&row.2) {
                kept_rows.push(*row);
            }
        }
    }

    build_filtered_rerank(
        ctx.boot_json,
        &ctx.protected,
        ctx.candidates.len(),
        &scored,
        &kept_rows,
    )
}

fn build_route_section(
    ctx: &BatchCtx<'_>,
    mut scores: Vec<PlaybookScore>,
) -> Result<BatchRouteSection, String> {
    scores.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    let max_k = ctx
        .opts
        .max_playbooks
        .unwrap_or(MAX_SELECTED_PLAYBOOKS)
        .min(MAX_SELECTED_PLAYBOOKS);
    let route_min = ctx.opts.min_score.unwrap_or(DEFAULT_ROUTE_MIN_SCORE);
    let top_playbooks: Vec<String> = scores
        .iter()
        .filter(|s| s.score >= route_min)
        .take(max_k)
        .map(|s| s.id.clone())
        .collect();

    let (min_tier, floor_applied) = clamp_tier_upward(
        ctx.roles,
        &ClampContext {
            role: ctx.opts.role.as_deref(),
            requested_tier: ctx.opts.requested_tier,
            context: ctx.opts.context.as_deref(),
            brief: ctx.brief,
            risk_flags: &ctx.risk_flags,
        },
    )?;
    let mcp_profile = select_mcp_profile(ctx.brief, ctx.opts.role.as_deref(), &ctx.risk_flags);

    Ok(BatchRouteSection {
        top_playbooks,
        playbook_scores: scores,
        min_tier,
        floor_applied,
        mcp_profile,
        risk_flags: ctx.risk_flags.iter().cloned().collect(),
    })
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;
    use crate::config::{Config, Provider};
    use crate::types::{Answer, AnswerValue};

    #[test]
    fn apply_rerank_answers_rejects_nan_score_and_mismatched_kind() {
        let client = Client::new(Config::default()).expect("client");
        let boot = json!({
            "v": 1,
            "ok": true,
            "data": { "hot": [{ "id": "DEC-1", "text": "hello", "heat": 500 }] }
        });
        let roles = RolesCatalog::absent();
        let opts = BatchPreflightOptions::default();
        let ctx = BatchCtx {
            client: &client,
            boot_json: &boot,
            protected: Vec::new(),
            candidates: vec![boot["data"]["hot"][0].clone()],
            brief: "Fix bug",
            playbooks: &[],
            roles: &roles,
            opts: &opts,
            risk_flags: BTreeSet::new(),
            started: Instant::now(),
        };

        for (kind, score) in [("score", f64::NAN), ("noul", 2.0)] {
            let mut answers = BTreeMap::new();
            answers.insert(
                "m_0".to_owned(),
                Answer {
                    kind: kind.to_owned(),
                    value: AnswerValue::Score(score),
                    probabilities: BTreeMap::new(),
                    confidence: 0.9,
                    legend: None,
                },
            );
            let resp = DecisionResponse {
                ok: true,
                provider: Provider::OpenRouter,
                model: "liquid/d1.3-ultra".to_owned(),
                latency_ms: 1,
                cost_usd: None,
                input_tokens: None,
                answers,
                error: None,
                offline: false,
            };
            assert!(
                apply_rerank_answers(&ctx, &resp).is_err(),
                "must reject kind={kind} score={score}"
            );
        }
    }
}
