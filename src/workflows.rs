//! High-leverage System-1 decision workflows built on `Client`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::client::Client;
use crate::config::Provider;
use crate::types::{DecisionRequest, DecisionResponse, Question};

pub use crate::rerank::{
    MAX_MEMORY_SNIPPET_CHARS, MemoryScore, RerankDryRunStats, RerankResult, RerankStats,
    rerank_engram,
};

/// Maximum characters included from a diff in `review_risk`.
pub const MAX_DIFF_CHARS: usize = 64_000;

const DEFAULT_UI_CHECKS: [(&str, &str); 3] = [
    (
        "blank_or_crashed",
        "Is the rendered UI blank, empty, stuck on a spinner, or showing an uncaught crash/error overlay?",
    ),
    (
        "clipped_or_overlapping_text",
        "Is any visible text clipped, cut off unexpectedly, or overlapping other text or UI controls?",
    ),
    (
        "broken_layout_or_theme",
        "Are there broken layout alignments, overflowing containers, unreadable contrast, missing assets/styles, or broken light/dark theme colors?",
    ),
];

/// Optional routing and execution overrides shared across workflows.
#[derive(Debug, Clone, Default)]
pub struct WorkflowOptions {
    pub provider: Option<Provider>,
    pub model: Option<String>,
    pub timeout_ms: Option<u64>,
    pub dry_run: bool,
    pub offline: bool,
}

/// Result of `review_risk` (flat JSON parity with `DecisionResponse` plus `truncated`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReviewRiskResponse {
    #[serde(flatten)]
    pub response: DecisionResponse,
    pub truncated: bool,
}

/// Result of `check_ui` (flat JSON parity with `DecisionResponse` plus defect verdict).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckUiResponse {
    #[serde(flatten)]
    pub response: DecisionResponse,
    pub defects_detected: Vec<String>,
    pub passed: bool,
}

/// Classify candidate memory text for durability, Engram kind, and secret risk.
pub fn triage_memory(
    client: &Client,
    text: &str,
    opts: &WorkflowOptions,
) -> Result<DecisionResponse, String> {
    if text.trim().is_empty() {
        return Err("input text cannot be empty".to_owned());
    }
    let req = DecisionRequest {
        text: text.to_owned(),
        questions: triage_questions(),
        media_paths: Vec::new(),
        provider: opts.provider,
        model: opts.model.clone(),
        timeout_ms: opts.timeout_ms,
    };
    let effective_client;
    let target = if opts.offline && !client.is_offline() {
        effective_client = client.clone().with_offline(true);
        &effective_client
    } else {
        client
    };
    Ok(target.decide(&req))
}

/// Score diff risk level, security/data-safety touch, and recommended review tier.
pub fn review_risk(
    client: &Client,
    diff_text: &str,
    opts: &WorkflowOptions,
) -> Result<ReviewRiskResponse, String> {
    if diff_text.trim().is_empty() {
        return Err("diff text cannot be empty".to_owned());
    }
    let (trimmed, truncated) = truncate_chars_owned(diff_text, MAX_DIFF_CHARS);
    let req = DecisionRequest {
        text: trimmed,
        questions: review_risk_questions(),
        media_paths: Vec::new(),
        provider: opts.provider,
        model: opts.model.clone(),
        timeout_ms: opts.timeout_ms,
    };
    let effective_client;
    let target = if opts.offline && !client.is_offline() {
        effective_client = client.clone().with_offline(true);
        &effective_client
    } else {
        client
    };
    let response = target.decide(&req);
    Ok(ReviewRiskResponse {
        response,
        truncated,
    })
}

/// Evaluate a UI screenshot with Gemini multimodal calibrated checks.
pub fn check_ui(
    client: &Client,
    image_path: &Path,
    checks: Option<&BTreeMap<String, String>>,
    opts: &WorkflowOptions,
) -> Result<CheckUiResponse, String> {
    let mut questions = BTreeMap::new();
    for (qid, prompt) in DEFAULT_UI_CHECKS {
        questions.insert(qid.to_owned(), Question::noul(prompt));
    }
    if let Some(custom) = checks {
        for (qid, prompt) in custom {
            let clean_id = qid.trim();
            let clean_prompt = prompt.trim();
            if clean_id.is_empty() || clean_prompt.is_empty() {
                return Err(format!("invalid custom check: {qid:?}"));
            }
            questions.insert(clean_id.to_owned(), Question::noul(clean_prompt));
        }
    }
    let req = DecisionRequest {
        text: "Inspect this rendered UI screenshot carefully and evaluate each visual check."
            .to_owned(),
        media_paths: vec![image_path.to_path_buf()],
        questions,
        provider: opts.provider,
        model: opts.model.clone(),
        timeout_ms: opts.timeout_ms,
    };
    let effective_client;
    let target = if opts.offline && !client.is_offline() {
        effective_client = client.clone().with_offline(true);
        &effective_client
    } else {
        client
    };
    let response = target.decide(&req);
    let (defects_detected, passed) = if response.ok {
        let defects: Vec<String> = DEFAULT_UI_CHECKS
            .iter()
            .filter_map(|(qid, _)| {
                let detected = response
                    .answers
                    .get(*qid)
                    .and_then(|ans| ans.as_bool())
                    .unwrap_or(false);
                if detected {
                    Some((*qid).to_owned())
                } else {
                    None
                }
            })
            .collect();
        let ok = defects.is_empty();
        (defects, ok)
    } else {
        (Vec::new(), false)
    };
    Ok(CheckUiResponse {
        response,
        defects_detected,
        passed,
    })
}

fn triage_questions() -> BTreeMap<String, Question> {
    let mut questions = BTreeMap::new();
    questions.insert(
        "worth_remembering".to_owned(),
        Question::noul(
            "Does this text capture a durable engineering invariant, architectural decision, \
             root-cause finding, or active blocker worth saving in project memory \
             (as opposed to routine chatter, transient status, or noise)?",
        ),
    );
    let mut kind_criteria = BTreeMap::new();
    kind_criteria.insert(
        "invariant".to_owned(),
        "Permanent rule, contract, or safety constraint that must always hold".to_owned(),
    );
    kind_criteria.insert(
        "decision".to_owned(),
        "Architectural, design, or product choice with rationale".to_owned(),
    );
    kind_criteria.insert(
        "finding".to_owned(),
        "Empirical discovery, root cause, environment quirk, or benchmark result".to_owned(),
    );
    kind_criteria.insert(
        "blocker".to_owned(),
        "Unresolved impediment blocking current work".to_owned(),
    );
    kind_criteria.insert(
        "noise".to_owned(),
        "Ephemeral chatter, trivial status, or not worth storing".to_owned(),
    );
    questions.insert(
        "kind".to_owned(),
        Question::choice(
            "Classify the memory into its single best Engram kind.",
            kind_criteria,
        ),
    );
    questions.insert(
        "secret_risk".to_owned(),
        Question::noul(
            "Does this text contain or appear to expose an API key, password, bearer token, \
             private key, credential, or sensitive secret that must NOT be stored?",
        ),
    );
    questions
}

fn review_risk_questions() -> BTreeMap<String, Question> {
    let mut questions = BTreeMap::new();
    questions.insert(
        "risk_level".to_owned(),
        Question::score(
            "Score the engineering and production risk of this diff or change summary.",
            [
                "low: trivial formatting, docs, comments, or isolated non-critical edit",
                "medium: normal feature or localized bugfix with bounded blast radius",
                "high: core logic, concurrency, persistence, schema/migration, or state transitions",
                "critical: security, auth, secrets, irreversible data mutations, or wide blast radius",
            ],
        ),
    );
    questions.insert(
        "touches_security_or_data_safety".to_owned(),
        Question::noul(
            "Does this change touch authentication, authorization, secrets/credentials, \
             untrusted-input validation, SQL/storage integrity, migrations, locking, \
             or destructive/irreversible file or data operations?",
        ),
    );
    let mut tier_criteria = BTreeMap::new();
    tier_criteria.insert(
        "none".to_owned(),
        "Trivial change requiring no dedicated review".to_owned(),
    );
    tier_criteria.insert(
        "fast".to_owned(),
        "Standard single-model review is sufficient".to_owned(),
    );
    tier_criteria.insert(
        "deep_cross_model".to_owned(),
        "High-risk or safety-critical change requiring deep cross-model review".to_owned(),
    );
    questions.insert(
        "review_tier".to_owned(),
        Question::choice(
            "Select the appropriate code review tier for this change.",
            tier_criteria,
        ),
    );
    questions
}

pub(crate) fn truncate_chars_owned(text: &str, max_chars: usize) -> (String, bool) {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => (text[..idx].to_owned(), true),
        None => (text.to_owned(), false),
    }
}
