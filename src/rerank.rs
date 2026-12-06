//! Batched fail-open reranking for Engram boot packets.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::Client;
use crate::config::Provider;
use crate::envelope::{is_protected_memory, replace_hot_items, validate_engram_envelope};
use crate::param_profiles::{
    DECIDE_RERANK_MODEL_ENV, DEFAULT_RERANK_FALLBACK_MODEL, resolve_env_model_with,
};
use crate::types::{DecisionRequest, DecisionResponse, Question};
use crate::workflows::{WorkflowOptions, truncate_chars_owned};

/// Maximum characters included per memory snippet when reranking.
pub const MAX_MEMORY_SNIPPET_CHARS: usize = 500;

const RELEVANCE_RUBRIC: [&str; 4] = [
    "0: irrelevant to the task",
    "1: tangential background",
    "2: directly relevant context or constraint",
    "3: critical invariant, bug, or requirement for the task",
];

/// Score record emitted in `RerankStats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryScore {
    pub id: String,
    pub score: f64,
}

/// Telemetry and accounting statistics for an executed `rerank_engram` run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RerankStats {
    pub total_hot: usize,
    pub pinned: usize,
    pub candidates: usize,
    pub kept: usize,
    pub kept_candidates: usize,
    pub dropped: usize,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub est_tokens_saved: usize,
    pub latency_ms: u64,
    pub cost_usd: Option<f64>,
    pub input_tokens: Option<u64>,
    pub provider: Option<Provider>,
    pub model: Option<String>,
    pub fallback_used: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kept_scores: Option<Vec<MemoryScore>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_scores: Option<Vec<MemoryScore>>,
}

/// Preview statistics emitted when `rerank_engram` runs with `dry_run: true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerankDryRunStats {
    pub total_hot: usize,
    pub pinned: usize,
    pub candidates: usize,
    pub question_count: usize,
    pub state_bytes: usize,
    pub fallback_used: bool,
}

/// Result of `rerank_engram` (either a filtered packet with stats, or a dry-run preview).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RerankResult {
    Filtered {
        ok: bool,
        packet: Value,
        stats: RerankStats,
    },
    DryRun {
        ok: bool,
        dry_run: bool,
        provider: Provider,
        model: String,
        stats: RerankDryRunStats,
    },
}

impl RerankResult {
    /// Extract the filtered Engram boot packet if this was not a dry run.
    pub fn packet(&self) -> Option<&Value> {
        match self {
            Self::Filtered { packet, .. } => Some(packet),
            Self::DryRun { .. } => None,
        }
    }
}

/// Filter non-protected Engram hot memories in ONE batched call; fail closed on invalid envelopes
/// and fail open on upstream API errors.
pub fn rerank_engram(
    client: &Client,
    boot_json: &Value,
    task: &str,
    top_k: usize,
    min_score: f64,
    opts: &WorkflowOptions,
) -> Result<RerankResult, String> {
    if task.trim().is_empty() {
        return Err("task must be a non-empty string".to_owned());
    }
    let hot_items = validate_engram_envelope(boot_json)?;
    let mut protected = Vec::new();
    let mut candidates = Vec::new();
    for item in hot_items {
        if is_protected_memory(&item) {
            protected.push(item);
        } else {
            candidates.push(item);
        }
    }
    if !opts.dry_run && protected.len() > top_k {
        eprintln!(
            "engram-reflex: warning: {} protected memories (pinned/invariant/security/data-safety) exceed top_k budget ({}); retaining all protected memories",
            protected.len(),
            top_k
        );
    }
    if !opts.dry_run && (client.is_offline() || opts.offline) {
        let reason = client
            .offline_reason()
            .unwrap_or("offline mode enabled (zero-egress)")
            .to_owned();
        return Ok(build_rerank_fallback(
            boot_json,
            FallbackContext {
                pinned_count: protected.len(),
                candidates_count: candidates.len(),
                resp: None,
                offline: true,
                error: reason,
            },
        ));
    }
    if candidates.is_empty() {
        return Ok(empty_rerank_result(boot_json, protected.len()));
    }

    let req = build_rerank_request(task, &candidates, opts);
    let primary_model = resolve_env_model_with(
        opts.model.as_deref(),
        DECIDE_RERANK_MODEL_ENV,
        &client.config().default_text_model,
        |name| std::env::var(name).ok(),
    );
    if opts.dry_run {
        let mut preview_req = req.clone();
        if preview_req.model.is_none() {
            preview_req.model = Some(primary_model);
        }
        let (provider, model) = client.resolve_route(&preview_req);
        return Ok(RerankResult::DryRun {
            ok: true,
            dry_run: true,
            provider,
            model,
            stats: RerankDryRunStats {
                total_hot: protected.len() + candidates.len(),
                pinned: protected.len(),
                candidates: candidates.len(),
                question_count: req.questions.len(),
                state_bytes: req.text.len(),
                fallback_used: false,
            },
        });
    }

    let resp = client.decide_with_failover(&req, &primary_model, DEFAULT_RERANK_FALLBACK_MODEL);
    if !resp.ok {
        return Ok(build_rerank_fallback(
            boot_json,
            FallbackContext {
                pinned_count: protected.len(),
                candidates_count: candidates.len(),
                resp: Some(&resp),
                offline: resp.offline,
                error: resp
                    .error
                    .clone()
                    .unwrap_or_else(|| "rerank decision failed".to_owned()),
            },
        ));
    }
    select_and_pack_rerank(boot_json, &protected, &candidates, &resp, top_k, min_score)
}

fn format_memory_line(idx: usize, item: &Value) -> String {
    let mem_id = item
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("idx-{idx}"));
    let kind = item.get("kind").and_then(Value::as_str).unwrap_or("note");
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let raw_text = item.get("text").and_then(Value::as_str).unwrap_or("");
    let collapsed = raw_text.split_whitespace().collect::<Vec<_>>().join(" ");
    let (snippet, was_cut) = truncate_chars_owned(&collapsed, MAX_MEMORY_SNIPPET_CHARS);
    let text = if was_cut {
        format!("{snippet}...")
    } else {
        snippet
    };
    if title.is_empty() {
        format!("[m_{idx}] id={mem_id} kind={kind} | {text}")
    } else {
        format!("[m_{idx}] id={mem_id} kind={kind} title={title} | {text}")
    }
}

fn build_rerank_request(
    task: &str,
    candidates: &[Value],
    opts: &WorkflowOptions,
) -> DecisionRequest {
    let mut lines = Vec::with_capacity(candidates.len() + 3);
    lines.push(format!("Task:\n{}", task.trim()));
    lines.push(String::new());
    lines.push("Candidate project memories:".to_owned());

    let mut questions = BTreeMap::new();
    for (idx, item) in candidates.iter().enumerate() {
        lines.push(format_memory_line(idx, item));
        let mem_id = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("idx-{idx}"));
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("note");
        questions.insert(
            format!("m_{idx}"),
            Question::score(
                format!(
                    "Rate how relevant memory [m_{idx}] ({mem_id}, {kind}) is to completing the Task above. \
                     Score overlap with the task's subsystem, language, files, or bug; \
                     score unrelated domains (e.g. website/UI notes during a database/backend task) as 0."
                ),
                RELEVANCE_RUBRIC,
            ),
        );
    }

    DecisionRequest {
        text: lines.join("\n"),
        questions,
        media_paths: Vec::new(),
        provider: opts.provider,
        model: opts.model.clone(),
        timeout_ms: opts.timeout_ms,
    }
}

fn compact_byte_len(val: &Value) -> usize {
    serde_json::to_vec(val).map(|b| b.len()).unwrap_or(0)
}

fn round_four(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

struct FallbackContext<'a> {
    pinned_count: usize,
    candidates_count: usize,
    resp: Option<&'a DecisionResponse>,
    offline: bool,
    error: String,
}

fn build_rerank_fallback(boot_json: &Value, ctx: FallbackContext<'_>) -> RerankResult {
    let total = ctx.pinned_count + ctx.candidates_count;
    let bytes_total = compact_byte_len(boot_json);
    RerankResult::Filtered {
        ok: true,
        packet: boot_json.clone(),
        stats: RerankStats {
            total_hot: total,
            pinned: ctx.pinned_count,
            candidates: ctx.candidates_count,
            kept: total,
            kept_candidates: ctx.candidates_count,
            dropped: 0,
            bytes_before: bytes_total,
            bytes_after: bytes_total,
            est_tokens_saved: 0,
            latency_ms: ctx.resp.map_or(0, |r| r.latency_ms),
            cost_usd: ctx.resp.map_or(Some(0.0), |r| r.cost_usd),
            input_tokens: ctx.resp.map_or(Some(0), |r| r.input_tokens),
            provider: ctx.resp.map(|r| r.provider),
            model: ctx.resp.map(|r| r.model.clone()),
            fallback_used: true,
            offline: ctx.offline,
            error: Some(ctx.error),
            kept_scores: None,
            dropped_scores: None,
        },
    }
}

fn empty_rerank_result(boot_json: &Value, pinned_count: usize) -> RerankResult {
    let bytes_total = compact_byte_len(boot_json);
    RerankResult::Filtered {
        ok: true,
        packet: boot_json.clone(),
        stats: RerankStats {
            total_hot: pinned_count,
            pinned: pinned_count,
            candidates: 0,
            kept: pinned_count,
            kept_candidates: 0,
            dropped: 0,
            bytes_before: bytes_total,
            bytes_after: bytes_total,
            est_tokens_saved: 0,
            latency_ms: 0,
            cost_usd: Some(0.0),
            input_tokens: Some(0),
            provider: None,
            model: None,
            fallback_used: false,
            offline: false,
            error: None,
            kept_scores: Some(Vec::new()),
            dropped_scores: Some(Vec::new()),
        },
    }
}

fn select_and_pack_rerank(
    boot_json: &Value,
    pinned: &[Value],
    candidates: &[Value],
    resp: &DecisionResponse,
    top_k: usize,
    min_score: f64,
) -> Result<RerankResult, String> {
    let mut scored: Vec<(f64, f64, usize, &Value)> = Vec::with_capacity(candidates.len());
    for (idx, item) in candidates.iter().enumerate() {
        let qid = format!("m_{idx}");
        let Some(score) = resp.answers.get(&qid).and_then(|ans| ans.as_score()) else {
            return Ok(build_rerank_fallback(
                boot_json,
                FallbackContext {
                    pinned_count: pinned.len(),
                    candidates_count: candidates.len(),
                    resp: Some(resp),
                    offline: false,
                    error: format!("incomplete rerank response: missing answer {qid}"),
                },
            ));
        };
        let heat = item.get("heat").and_then(Value::as_f64).unwrap_or(0.0);
        scored.push((score, heat, idx, item));
    }

    let mut eligible: Vec<(f64, f64, usize, &Value)> = scored
        .iter()
        .copied()
        .filter(|row| row.0 >= min_score)
        .collect();
    eligible.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    eligible.truncate(top_k);

    let kept_indices: HashSet<usize> = eligible.iter().map(|row| row.2).collect();
    let dropped_entries: Vec<(f64, f64, usize, &Value)> = scored
        .iter()
        .copied()
        .filter(|row| !kept_indices.contains(&row.2))
        .collect();

    let mut filtered_packet = boot_json.clone();
    let mut new_hot = Vec::with_capacity(pinned.len() + eligible.len());
    new_hot.extend(pinned.iter().cloned());
    new_hot.extend(eligible.iter().map(|row| row.3.clone()));
    replace_hot_items(&mut filtered_packet, new_hot)?;

    let bytes_before = compact_byte_len(boot_json);
    let bytes_after = compact_byte_len(&filtered_packet);
    let est_tokens_saved =
        ((bytes_before.saturating_sub(bytes_after)) as f64 / 4.0).round() as usize;

    let to_mem_score = |row: &(f64, f64, usize, &Value)| MemoryScore {
        id: row
            .3
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        score: round_four(row.0),
    };

    Ok(RerankResult::Filtered {
        ok: true,
        packet: filtered_packet,
        stats: RerankStats {
            total_hot: pinned.len() + candidates.len(),
            pinned: pinned.len(),
            candidates: candidates.len(),
            kept: pinned.len() + eligible.len(),
            kept_candidates: eligible.len(),
            dropped: dropped_entries.len(),
            bytes_before,
            bytes_after,
            est_tokens_saved,
            latency_ms: resp.latency_ms,
            cost_usd: resp.cost_usd,
            input_tokens: resp.input_tokens,
            provider: Some(resp.provider),
            model: Some(resp.model.clone()),
            fallback_used: false,
            offline: false,
            error: None,
            kept_scores: Some(eligible.iter().map(to_mem_score).collect()),
            dropped_scores: Some(dropped_entries.iter().map(to_mem_score).collect()),
        },
    })
}
