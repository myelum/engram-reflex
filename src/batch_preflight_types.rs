//! Wire types, request builder, and answer parsing for `decide batch-preflight`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::Provider;
use crate::rerank::{MAX_MEMORY_SNIPPET_CHARS, MemoryScore};
use crate::route::{
    DEFAULT_ROUTE_TIMEOUT_MS, NOUL_RISK_THRESHOLD, PlaybookScore, PlaybookSpec, RouteBackend,
    RouteOptions, Tier,
};
use crate::types::{DecisionRequest, DecisionResponse, Question};
use crate::workflows::truncate_chars_owned;

/// Wire schema identifier emitted by `decide batch-preflight`.
pub const BATCH_PREFLIGHT_SCHEMA: &str = "batch_preflight.v1";

/// Default shared wall-clock deadline (ms) for online `decide batch-preflight`.
pub const DEFAULT_BATCH_TIMEOUT_MS: u64 = DEFAULT_ROUTE_TIMEOUT_MS;

/// Default minimum relevance score (`0..=3`) for non-protected hot memories.
pub const DEFAULT_BATCH_RERANK_MIN_SCORE: f64 = 1.0;

/// Default maximum non-protected memories retained unless raised by `min_hot`.
pub const DEFAULT_BATCH_TOP_K: usize = 10;

const MAX_BRIEF_CHARS: usize = 4_000;
const MAX_PLAYBOOK_DESC_CHARS: usize = 240;

const MEMORY_SCORE_RUBRIC: [&str; 4] = [
    "0: irrelevant to the task",
    "1: tangential background",
    "2: directly relevant context or constraint",
    "3: critical invariant, bug, or requirement for the task",
];

const PLAYBOOK_SCORE_RUBRIC: [&str; 4] = [
    "0: irrelevant to this task brief",
    "1: tangential or unnecessary for this brief",
    "2: directly helpful playbook for this brief",
    "3: essential playbook directly matching this brief's core risk or workflow",
];

/// Runtime options for `batch_preflight`.
#[derive(Debug, Clone, Default)]
pub struct BatchPreflightOptions {
    pub role: Option<String>,
    pub context: Option<String>,
    pub paths: Vec<String>,
    pub requested_tier: Option<Tier>,
    pub manifest_path: Option<PathBuf>,
    pub playbooks_dir: Option<PathBuf>,
    pub roles_path: Option<PathBuf>,
    pub max_playbooks: Option<usize>,
    pub min_score: Option<f64>,
    pub min_hot: Option<usize>,
    pub top_k: Option<usize>,
    pub model: Option<String>,
    pub timeout_ms: Option<u64>,
    pub offline: bool,
}

impl BatchPreflightOptions {
    pub(crate) fn to_route_options(&self) -> RouteOptions {
        RouteOptions {
            role: self.role.clone(),
            context: self.context.clone(),
            paths: self.paths.clone(),
            requested_tier: self.requested_tier,
            manifest_path: self.manifest_path.clone(),
            playbooks_dir: self.playbooks_dir.clone(),
            roles_path: self.roles_path.clone(),
            max_playbooks: self.max_playbooks,
            min_score: self.min_score,
            model: normalize_optional_model(self.model.as_deref()),
            timeout_ms: self.timeout_ms,
            offline: self.offline,
        }
    }
}

/// Reranking statistics included in `batch_preflight.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchRerankStats {
    pub total_hot: usize,
    pub pinned: usize,
    pub candidates: usize,
    pub kept: usize,
    pub kept_candidates: usize,
    pub dropped: usize,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub est_tokens_saved: usize,
    pub fallback_used: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kept_scores: Option<Vec<MemoryScore>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_scores: Option<Vec<MemoryScore>>,
}

/// Rerank section of `batch_preflight.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchRerankSection {
    pub boot: Value,
    pub stats: BatchRerankStats,
}

/// Route section of `batch_preflight.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchRouteSection {
    pub top_playbooks: Vec<String>,
    pub playbook_scores: Vec<PlaybookScore>,
    pub min_tier: Tier,
    pub floor_applied: bool,
    pub mcp_profile: String,
    pub risk_flags: Vec<String>,
}

/// Typed `batch_preflight.v1` response combining boot rerank + spawn-time routing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchPreflightResult {
    pub ok: bool,
    pub schema: String,
    pub backend: RouteBackend,
    pub model: Option<String>,
    pub fallback_used: bool,
    pub offline: bool,
    pub latency_ms: u64,
    pub http_requests: u8,
    pub rerank: BatchRerankSection,
    pub route: BatchRouteSection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Build ONE combined `DecisionRequest` merging `m_*`, `pb_*`, and safety `noul` questions.
pub(crate) fn build_combined_request(
    brief: &str,
    candidates: &[Value],
    playbooks: &[PlaybookSpec],
    opts: &BatchPreflightOptions,
    timeout_ms: u64,
) -> DecisionRequest {
    let (bounded_brief, _) = truncate_chars_owned(brief.trim(), MAX_BRIEF_CHARS);
    let mut lines = Vec::with_capacity(candidates.len() + playbooks.len() + 8);
    lines.push(format!("Task brief:\n{bounded_brief}"));
    if let Some(role) = opts.role.as_deref().filter(|r| !r.trim().is_empty()) {
        lines.push(format!("Requested role: {}", role.trim()));
    }
    if !opts.paths.is_empty() {
        lines.push(format!("Target paths: {}", opts.paths.join(", ")));
    }

    let mut questions = BTreeMap::new();
    append_memory_questions(candidates, &mut lines, &mut questions);
    append_playbook_questions(playbooks, &mut lines, &mut questions);
    append_safety_questions(&mut questions);

    DecisionRequest {
        text: lines.join("\n"),
        questions,
        media_paths: Vec::new(),
        provider: Some(Provider::OpenRouter),
        model: normalize_optional_model(opts.model.as_deref()),
        timeout_ms: Some(timeout_ms),
    }
}

fn normalize_optional_model(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn append_memory_questions(
    candidates: &[Value],
    lines: &mut Vec<String>,
    questions: &mut BTreeMap<String, Question>,
) {
    if candidates.is_empty() {
        return;
    }
    lines.push(String::new());
    lines.push("Candidate project memories:".to_owned());
    for (idx, item) in candidates.iter().enumerate() {
        let mem_id = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("idx-{idx}"));
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("note");
        lines.push(format_memory_line(idx, &mem_id, kind, item));
        questions.insert(
            format!("m_{idx}"),
            Question::score(
                format!(
                    "Rate how relevant memory [m_{idx}] ({mem_id}, {kind}) is to completing \
                     the Task brief above. Score unrelated domains as 0."
                ),
                MEMORY_SCORE_RUBRIC,
            ),
        );
    }
}

fn append_playbook_questions(
    playbooks: &[PlaybookSpec],
    lines: &mut Vec<String>,
    questions: &mut BTreeMap<String, Question>,
) {
    lines.push(String::new());
    lines.push("Candidate playbooks:".to_owned());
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
                    "Rate how relevant playbook [pb_{idx}] ({}) is to executing the Task brief \
                     above. Score 0 for trivial edits or unrelated domains; score 2-3 only when \
                     this playbook directly addresses a core risk, boundary, or verification need.",
                    pb.id
                ),
                PLAYBOOK_SCORE_RUBRIC,
            ),
        );
    }
}

fn append_safety_questions(questions: &mut BTreeMap<String, Question>) {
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
}

fn format_memory_line(idx: usize, mem_id: &str, kind: &str, item: &Value) -> String {
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let raw_text = item.get("text").and_then(Value::as_str).unwrap_or("");
    let collapsed = raw_text.split_whitespace().collect::<Vec<_>>().join(" ");
    let (snippet, was_cut) = truncate_chars_owned(&collapsed, MAX_MEMORY_SNIPPET_CHARS);
    let ellipsis = if was_cut { "..." } else { "" };
    if title.is_empty() {
        format!("[m_{idx}] id={mem_id} kind={kind} | {snippet}{ellipsis}")
    } else {
        format!("[m_{idx}] id={mem_id} kind={kind} title={title} | {snippet}{ellipsis}")
    }
}

/// Strictly parse `pb_*` score answers and `elevated_safety_risk`/`requires_winvm` noul answers.
pub(crate) fn parse_route_answers(
    playbooks: &[PlaybookSpec],
    resp: &DecisionResponse,
) -> Result<(Vec<PlaybookScore>, Vec<String>), String> {
    let mut scores = Vec::with_capacity(playbooks.len());
    for (idx, pb) in playbooks.iter().enumerate() {
        let qid = format!("pb_{idx}");
        let ans = resp
            .answers
            .get(&qid)
            .ok_or_else(|| format!("incomplete batch response: missing score answer {qid}"))?;
        if ans.kind != "score" {
            return Err(format!("invalid batch response: {qid} unexpected type"));
        }
        let Some(score) = ans.as_score() else {
            return Err(format!("invalid batch response: {qid} missing score"));
        };
        if !score.is_finite() || !(0.0..=3.0).contains(&score) {
            return Err(format!(
                "invalid batch response: {qid} score outside 0..=3 range"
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
            .ok_or_else(|| format!("incomplete batch response: missing safety answer {qid}"))?;
        if ans.kind != "noul" || ans.as_bool().is_none() {
            return Err(format!("invalid batch response: {qid} unexpected type"));
        }
        let Some(p_yes) = ans.probabilities.get("true").copied() else {
            return Err(format!("invalid batch response: {qid} missing probability"));
        };
        if !p_yes.is_finite() || !(0.0..=1.0).contains(&p_yes) {
            return Err(format!(
                "invalid batch response: {qid} probability outside 0..=1 range"
            ));
        }
        if p_yes >= NOUL_RISK_THRESHOLD {
            noul_flags.push(qid.to_owned());
        }
    }
    Ok((scores, noul_flags))
}

pub(crate) fn rerank_preserve_all(
    boot_json: &Value,
    pinned: usize,
    candidates: usize,
    fallback_used: bool,
) -> BatchRerankSection {
    let total = pinned + candidates;
    let bytes = compact_byte_len(boot_json);
    BatchRerankSection {
        boot: boot_json.clone(),
        stats: BatchRerankStats {
            total_hot: total,
            pinned,
            candidates,
            kept: total,
            kept_candidates: candidates,
            dropped: 0,
            bytes_before: bytes,
            bytes_after: bytes,
            est_tokens_saved: 0,
            fallback_used,
            kept_scores: None,
            dropped_scores: None,
        },
    }
}

pub(crate) fn to_mem_score(row: &(f64, f64, usize, &Value)) -> MemoryScore {
    MemoryScore {
        id: row
            .3
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        score: (row.0 * 10_000.0).round() / 10_000.0,
    }
}

pub(crate) fn compact_byte_len(val: &Value) -> usize {
    serde_json::to_vec(val).map(|b| b.len()).unwrap_or(0)
}

pub(crate) fn build_filtered_rerank(
    boot_json: &Value,
    protected: &[Value],
    candidates_len: usize,
    scored: &[(f64, f64, usize, &Value)],
    kept_rows: &[(f64, f64, usize, &Value)],
) -> Result<BatchRerankSection, String> {
    let kept_indices: std::collections::HashSet<usize> = kept_rows.iter().map(|r| r.2).collect();
    let dropped_rows: Vec<_> = scored
        .iter()
        .copied()
        .filter(|r| !kept_indices.contains(&r.2))
        .collect();

    let mut filtered_boot = boot_json.clone();
    let mut new_hot = Vec::with_capacity(protected.len() + kept_rows.len());
    new_hot.extend(protected.iter().cloned());
    new_hot.extend(kept_rows.iter().map(|r| r.3.clone()));
    crate::envelope::replace_hot_items(&mut filtered_boot, new_hot)?;

    let bytes_before = compact_byte_len(boot_json);
    let bytes_after = compact_byte_len(&filtered_boot);
    let est_tokens_saved =
        ((bytes_before.saturating_sub(bytes_after)) as f64 / 4.0).round() as usize;

    Ok(BatchRerankSection {
        boot: filtered_boot,
        stats: BatchRerankStats {
            total_hot: protected.len() + candidates_len,
            pinned: protected.len(),
            candidates: candidates_len,
            kept: protected.len() + kept_rows.len(),
            kept_candidates: kept_rows.len(),
            dropped: dropped_rows.len(),
            bytes_before,
            bytes_after,
            est_tokens_saved,
            fallback_used: false,
            kept_scores: Some(kept_rows.iter().map(to_mem_score).collect()),
            dropped_scores: Some(dropped_rows.iter().map(to_mem_score).collect()),
        },
    })
}
