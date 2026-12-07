//! Opt-in closed-world multimodal UI visual check (`decide visual-check`, D928).
//!
//! Isolates `gemini-decision-1` (`POST /v1beta/decisions`) behind explicit opt-in and
//! enforces zero-egress blocking strictly BEFORE reading `GEMINI_API_KEY`, reading the
//! image file, or dialing any network socket.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::client::Client;
use crate::config::Provider;
use crate::egress::check_no_egress_sentinel;
use crate::media::{ContentBlock, build_media_block};
use crate::secret::{SecretString, expand_tilde_path, redact_secrets, scrub_home_paths};
use crate::types::{DecisionRequest, DecisionResponse, Question};
use crate::wire::WireInput;

pub const VISUAL_CHECK_SCHEMA: &str = "visual_check.v1";
pub const VISUAL_CHECK_MODEL: &str = "gemini-decision-1";
pub const DEFAULT_VISUAL_CHECK_THRESHOLD: f64 = 0.5;
pub const DEFAULT_VISUAL_CHECK_TIMEOUT_MS: u64 = 800;

/// Built-in closed-world UI/GPUI defect checks always evaluated alongside custom `--check`s.
pub const DEFAULT_VISUAL_CHECKS: [(&str, &str); 4] = [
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
        "Are there broken layout alignments, unreadable contrast, missing assets/styles, or broken light/dark theme colors?",
    ),
    (
        "horizontal_overflow",
        "Does any UI element, table, card, or text overflow horizontally beyond its container or viewport bounds?",
    ),
];

#[derive(Debug, Clone)]
pub struct VisualCheckOptions {
    pub custom_checks: BTreeMap<String, String>,
    pub threshold: f64,
    pub timeout_ms: u64,
    pub offline: bool,
}

impl Default for VisualCheckOptions {
    fn default() -> Self {
        Self {
            custom_checks: BTreeMap::new(),
            threshold: DEFAULT_VISUAL_CHECK_THRESHOLD,
            timeout_ms: DEFAULT_VISUAL_CHECK_TIMEOUT_MS,
            offline: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualCheckDetail {
    pub detected: bool,
    pub probability: f64,
    pub confidence: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualCheckError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum VisualCheckResult {
    Evaluated {
        ok: bool,
        schema: String,
        model: String,
        passed: bool,
        threshold: f64,
        defects_detected: Vec<String>,
        checks: BTreeMap<String, VisualCheckDetail>,
        latency_ms: u64,
    },
    Error {
        ok: bool,
        schema: String,
        error: VisualCheckError,
        offline: bool,
        sockets_dialed: u8,
    },
}

impl VisualCheckResult {
    pub const fn is_ok(&self) -> bool {
        match self {
            Self::Evaluated { ok, .. } | Self::Error { ok, .. } => *ok,
        }
    }
}

/// Run a closed-world `gemini-decision-1` UI defect check on `image_path`.
pub fn visual_check(
    client: &Client,
    image_path: &Path,
    opts: &VisualCheckOptions,
) -> VisualCheckResult {
    let started = Instant::now();

    // 1. STRICT ZERO-EGRESS GATE: before key read, image read, DNS, or sockets.
    if let Some(reason) = resolve_zero_egress_block(client, image_path, opts) {
        return error_result("offline_blocked", reason, true, 0);
    }
    let questions = match validate_and_build_questions(opts) {
        Ok(q) => q,
        Err(msg) => return error_result("invalid_input", msg, false, 0),
    };
    let img_block = match build_media_block(image_path) {
        Ok(block @ ContentBlock::Image { .. }) => block,
        Ok(_) => {
            let msg = format!("visual-check requires an image: {}", image_path.display());
            return error_result("invalid_input", msg, false, 0);
        }
        Err(msg) => return error_result("invalid_input", msg, false, 0),
    };

    let prompt = "Inspect this rendered UI screenshot carefully and evaluate each closed-world visual defect check.".to_owned();
    let content = WireInput::Blocks(vec![
        ContentBlock::Text {
            text: prompt.clone(),
        },
        img_block,
    ]);
    let req = DecisionRequest {
        text: prompt,
        media_paths: Vec::new(),
        questions: questions.clone(),
        provider: Some(Provider::Gemini),
        model: Some(VISUAL_CHECK_MODEL.to_owned()),
        timeout_ms: Some(opts.timeout_ms),
    };
    let outcome = client.decide_with_content(&req, content);
    let resp = outcome.response;
    let sockets_dialed = u8::from(outcome.dialed);

    if resp.offline {
        let msg = resp
            .error
            .unwrap_or_else(|| "offline mode enabled (zero-egress)".to_owned());
        return error_result("offline_blocked", msg, true, 0);
    }
    if !resp.ok {
        let raw = resp
            .error
            .unwrap_or_else(|| "visual-check upstream request failed".to_owned());
        return error_result(
            "upstream_error",
            sanitize_online_error(&raw),
            false,
            sockets_dialed,
        );
    }
    evaluate_visual_answers(&questions, &resp, opts.threshold, started, sockets_dialed)
}

fn resolve_zero_egress_block(
    client: &Client,
    image_path: &Path,
    opts: &VisualCheckOptions,
) -> Option<String> {
    if opts.offline {
        return Some("offline mode enabled via --offline".to_owned());
    }
    if let Some(reason) = client.effective_offline_reason() {
        return Some(reason);
    }
    check_no_egress_sentinel(&expand_tilde_path(image_path)).offline_reason()
}

fn validate_and_build_questions(
    opts: &VisualCheckOptions,
) -> Result<BTreeMap<String, Question>, String> {
    if !opts.threshold.is_finite() || !(0.0..=1.0).contains(&opts.threshold) {
        return Err("threshold must be a finite number between 0.0 and 1.0".to_owned());
    }
    if opts.timeout_ms == 0 {
        return Err("timeout_ms must be positive".to_owned());
    }
    let mut questions = BTreeMap::new();
    for (qid, criteria) in DEFAULT_VISUAL_CHECKS {
        questions.insert(qid.to_owned(), Question::noul(criteria));
    }
    for (qid, criteria) in &opts.custom_checks {
        let (clean_id, clean_criteria) = (qid.trim(), criteria.trim());
        if clean_id.is_empty() || clean_criteria.is_empty() {
            return Err(format!("invalid custom check: {qid:?}"));
        }
        if DEFAULT_VISUAL_CHECKS
            .iter()
            .any(|(builtin, _)| *builtin == clean_id)
        {
            return Err(format!(
                "custom check {clean_id:?} collides with built-in visual check"
            ));
        }
        if questions.contains_key(clean_id) {
            return Err(format!("duplicate custom check id: {clean_id:?}"));
        }
        questions.insert(clean_id.to_owned(), Question::noul(clean_criteria));
    }
    Ok(questions)
}

fn evaluate_visual_answers(
    questions: &BTreeMap<String, Question>,
    resp: &DecisionResponse,
    threshold: f64,
    started: Instant,
    sockets_dialed: u8,
) -> VisualCheckResult {
    let mut checks = BTreeMap::new();
    let mut defects_detected = Vec::new();
    for qid in questions.keys() {
        let (p, conf) = match extract_noul_prob(qid, resp) {
            Ok(pair) => pair,
            Err((code, msg)) => return error_result(code, msg, false, sockets_dialed),
        };
        let detected = p >= threshold;
        if detected {
            defects_detected.push(qid.clone());
        }
        checks.insert(
            qid.clone(),
            VisualCheckDetail {
                detected,
                probability: round_four(p),
                confidence: round_four(conf),
            },
        );
    }
    let passed = defects_detected.is_empty();
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    VisualCheckResult::Evaluated {
        ok: true,
        schema: VISUAL_CHECK_SCHEMA.to_owned(),
        model: resp.model.clone(),
        passed,
        threshold,
        defects_detected,
        checks,
        latency_ms,
    }
}

fn extract_noul_prob(
    qid: &str,
    resp: &DecisionResponse,
) -> Result<(f64, f64), (&'static str, String)> {
    let Some(ans) = resp.answers.get(qid) else {
        return Err(("incomplete_response", format!("missing answer {qid}")));
    };
    if ans.kind != "noul" || ans.as_bool().is_none() {
        return Err(("invalid_response", format!("{qid} unexpected answer type")));
    }
    let Some(p_true) = ans.probabilities.get("true").copied() else {
        return Err(("invalid_response", format!("{qid} missing probability")));
    };
    if !p_true.is_finite() || !(0.0..=1.0).contains(&p_true) {
        return Err((
            "invalid_response",
            format!("{qid} probability out of 0..=1"),
        ));
    }
    if !ans.confidence.is_finite() || !(0.0..=1.0).contains(&ans.confidence) {
        return Err(("invalid_response", format!("{qid} confidence out of 0..=1")));
    }
    Ok((p_true, ans.confidence))
}

fn sanitize_online_error(raw: &str) -> String {
    let env_secret = std::env::var(Provider::Gemini.env_var_name())
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    match &env_secret {
        Some(secret) => redact_secrets(raw, &[secret]),
        None => raw.to_owned(),
    }
}

fn error_result(
    code: &str,
    message: String,
    offline: bool,
    sockets_dialed: u8,
) -> VisualCheckResult {
    VisualCheckResult::Error {
        ok: false,
        schema: VISUAL_CHECK_SCHEMA.to_owned(),
        error: VisualCheckError {
            code: code.to_owned(),
            message: scrub_home_paths(&message),
        },
        offline,
        sockets_dialed,
    }
}

fn round_four(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Answer, AnswerValue};

    #[test]
    fn rejects_non_finite_confidence_in_extract_noul_prob() {
        for bad_conf in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
            let mut probs = BTreeMap::new();
            probs.insert("true".to_owned(), 0.2);
            probs.insert("false".to_owned(), 0.8);
            let mut answers = BTreeMap::new();
            answers.insert(
                "blank_or_crashed".to_owned(),
                Answer {
                    kind: "noul".to_owned(),
                    value: AnswerValue::Bool(false),
                    probabilities: probs,
                    confidence: bad_conf,
                    legend: None,
                },
            );
            let resp = DecisionResponse {
                ok: true,
                provider: Provider::Gemini,
                model: VISUAL_CHECK_MODEL.to_owned(),
                latency_ms: 1,
                cost_usd: None,
                input_tokens: None,
                answers,
                error: None,
                offline: false,
            };
            let err = extract_noul_prob("blank_or_crashed", &resp).expect_err("must reject");
            assert_eq!(err.0, "invalid_response");
        }
    }
}
