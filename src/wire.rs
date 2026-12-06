//! Wire request payloads and response normalization for OpenRouter and Gemini Decisions APIs.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::config::Provider;
use crate::media::{ContentBlock, build_media_block};
use crate::secret::{SecretString, redact_secrets};
use crate::types::{Answer, AnswerValue, DecisionRequest, DecisionResponse, Question};

const MAX_ERROR_SNIPPET_CHARS: usize = 300;

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum WireInput {
    Text(String),
    Blocks(Vec<ContentBlock>),
}

#[derive(Serialize)]
pub(crate) struct OpenRouterPayload<'a> {
    pub(crate) model: &'a str,
    pub(crate) state: &'a WireInput,
    pub(crate) questions: &'a BTreeMap<String, Question>,
}

#[derive(Serialize)]
pub(crate) struct GeminiPayload<'a> {
    pub(crate) model: &'a str,
    pub(crate) input: &'a WireInput,
    pub(crate) questions: &'a BTreeMap<String, Question>,
}

pub(crate) fn build_input_content(req: &DecisionRequest) -> Result<WireInput, String> {
    let mut blocks = Vec::new();
    if !req.text.trim().is_empty() {
        blocks.push(ContentBlock::Text {
            text: req.text.clone(),
        });
    }
    for media_path in &req.media_paths {
        blocks.push(build_media_block(media_path)?);
    }
    if blocks.is_empty() {
        return Err("input cannot be empty; provide text and/or media".to_owned());
    }
    if blocks.len() == 1 && matches!(blocks[0], ContentBlock::Text { .. }) {
        return Ok(WireInput::Text(req.text.clone()));
    }
    Ok(WireInput::Blocks(blocks))
}

/// Extract a safe, secret-redacted diagnostic message from an upstream HTTP error body.
///
/// Only extracts decoded strings from recognized JSON error fields (`error.message`,
/// `error` string, or `message`), scrubbing all loaded secrets *before* truncating so
/// credentials straddling the truncation boundary can never leak. Unrecognized or raw
/// non-JSON bodies never echo raw bytes (P1-2).
pub(crate) fn extract_error_message_redacted(
    status: u16,
    raw_bytes: &[u8],
    secrets: &[&SecretString],
) -> String {
    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(raw_bytes) {
        let decoded = map
            .get("error")
            .and_then(|err_val| {
                err_val
                    .get("message")
                    .and_then(Value::as_str)
                    .or_else(|| err_val.as_str())
            })
            .or_else(|| map.get("message").and_then(Value::as_str));

        if let Some(msg) = decoded
            && !msg.trim().is_empty()
        {
            let scrubbed = redact_secrets(msg, secrets);
            let truncated = truncate_chars(&scrubbed, MAX_ERROR_SNIPPET_CHARS);
            return format!("HTTP {status}: {truncated}");
        }
    }
    format!("HTTP {status}: upstream returned unrecognized error body")
}

pub(crate) fn parse_success(
    provider: Provider,
    model: &str,
    elapsed_ms: u64,
    raw_bytes: &[u8],
) -> Result<DecisionResponse, String> {
    let body: Value = serde_json::from_slice(raw_bytes)
        .map_err(|err| format!("failed to parse provider response JSON: {err}"))?;
    let Some(obj) = body.as_object() else {
        return Err("response payload is not a JSON object".to_owned());
    };
    if let Some(feedback) = obj.get("prompt_feedback").and_then(Value::as_object)
        && let Some(reason) = feedback.get("block_reason").and_then(Value::as_str)
        && !reason.is_empty()
    {
        let detail = feedback
            .get("block_reason_message")
            .and_then(Value::as_str)
            .unwrap_or("");
        let msg = if detail.is_empty() {
            format!("input blocked ({reason})")
        } else {
            format!("input blocked ({reason}): {detail}")
        };
        return Err(msg);
    }
    let Some(raw_answers) = obj.get("answers").and_then(Value::as_object) else {
        return Err("response contained no answers".to_owned());
    };
    if raw_answers.is_empty() {
        return Err("response contained no answers".to_owned());
    }
    let mut answers = BTreeMap::new();
    for (qid, raw_ans) in raw_answers {
        answers.insert(qid.clone(), normalize_answer(raw_ans)?);
    }

    let usage = obj.get("usage").and_then(Value::as_object);
    let input_tokens = usage.and_then(|u| {
        u.get("input_tokens")
            .or_else(|| u.get("total_input_tokens"))
            .and_then(Value::as_u64)
    });
    let cost_usd = usage.and_then(|u| u.get("cost").and_then(Value::as_f64));
    let resolved_model = obj
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(model)
        .to_owned();

    Ok(DecisionResponse {
        ok: true,
        provider,
        model: resolved_model,
        latency_ms: elapsed_ms,
        cost_usd,
        input_tokens,
        answers,
        error: None,
        offline: false,
    })
}

fn normalize_answer(raw: &Value) -> Result<Answer, String> {
    let Some(obj) = raw.as_object() else {
        return Err("answer entry is not a JSON object".to_owned());
    };
    let kind = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| "answer missing 'type' field".to_owned())?;

    match kind {
        "noul" => normalize_noul(obj),
        "choice" | "score" => normalize_choice_or_score(kind, obj),
        other => Err(format!("unknown answer type: {other:?}")),
    }
}

fn normalize_noul(obj: &serde_json::Map<String, Value>) -> Result<Answer, String> {
    let p_true = obj
        .get("noul")
        .and_then(Value::as_f64)
        .ok_or_else(|| "noul answer missing numeric 'noul' field".to_owned())?;
    let p_false = (1.0 - p_true).clamp(0.0, 1.0);
    let confidence = obj
        .get("confidence")
        .and_then(Value::as_f64)
        .unwrap_or_else(|| p_true.max(p_false));
    let mut probabilities = BTreeMap::new();
    probabilities.insert("true".to_owned(), p_true);
    probabilities.insert("false".to_owned(), p_false);
    Ok(Answer {
        kind: "noul".to_owned(),
        value: AnswerValue::Bool(p_true >= 0.5),
        probabilities,
        confidence,
        legend: None,
    })
}

fn normalize_choice_or_score(
    kind: &str,
    obj: &serde_json::Map<String, Value>,
) -> Result<Answer, String> {
    let probabilities = parse_probabilities(obj.get("probabilities"));
    let confidence = obj
        .get("confidence")
        .and_then(Value::as_f64)
        .unwrap_or_else(|| probabilities.values().copied().fold(0.0_f64, f64::max));
    let value = if kind == "choice" {
        let chosen = obj
            .get("choice")
            .and_then(Value::as_str)
            .ok_or_else(|| "choice answer missing 'choice' string".to_owned())?;
        AnswerValue::Text(chosen.to_owned())
    } else {
        let score = obj
            .get("score")
            .and_then(Value::as_f64)
            .ok_or_else(|| "score answer missing numeric 'score' field".to_owned())?;
        AnswerValue::Score(score)
    };
    let legend = if kind == "score" {
        parse_legend(obj.get("legend"))
    } else {
        None
    };
    Ok(Answer {
        kind: kind.to_owned(),
        value,
        probabilities,
        confidence,
        legend,
    })
}

fn parse_probabilities(val: Option<&Value>) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    if let Some(Value::Object(map)) = val {
        for (k, v) in map {
            if let Some(prob) = v.as_f64() {
                out.insert(k.clone(), prob);
            }
        }
    }
    out
}

fn parse_legend(val: Option<&Value>) -> Option<BTreeMap<String, String>> {
    let Value::Object(map) = val? else {
        return None;
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let text = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        out.insert(k.clone(), text);
    }
    Some(out)
}

fn truncate_chars(text: &str, max_chars: usize) -> &str {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => &text[..idx],
        None => text,
    }
}
