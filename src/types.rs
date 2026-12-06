//! Core wire types for Decisions API requests, questions, and normalized responses.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::Provider;

/// A validated calibrated decision question using canonical wire `"criteria"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    Noul {
        instructions: String,
        criteria: Option<BTreeMap<String, String>>,
    },
    Choice {
        instructions: String,
        criteria: BTreeMap<String, String>,
    },
    Score {
        instructions: String,
        criteria: Vec<String>,
    },
}

impl Question {
    /// Construct a binary (`noul`) question.
    pub fn noul(instructions: impl Into<String>) -> Self {
        Self::Noul {
            instructions: instructions.into(),
            criteria: None,
        }
    }

    /// Construct a `choice` question with explicit label descriptions.
    pub fn choice(instructions: impl Into<String>, criteria: BTreeMap<String, String>) -> Self {
        Self::Choice {
            instructions: instructions.into(),
            criteria,
        }
    }

    /// Construct a `choice` question from bare option names (empty descriptions).
    pub fn choice_options(
        instructions: impl Into<String>,
        options: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let criteria = options
            .into_iter()
            .map(|opt| (opt.into(), String::new()))
            .collect();
        Self::Choice {
            instructions: instructions.into(),
            criteria,
        }
    }

    /// Construct a `score` question from ordered level descriptions.
    pub fn score(
        instructions: impl Into<String>,
        levels: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::Score {
            instructions: instructions.into(),
            criteria: levels.into_iter().map(Into::into).collect(),
        }
    }

    /// Validate and normalize this question, returning a clean canonical wire form.
    pub fn validate(&self, qid: &str) -> Result<Self, String> {
        match self {
            Self::Noul {
                instructions,
                criteria,
            } => {
                if instructions.trim().is_empty() {
                    return Err(format!("question {qid:?} requires non-empty instructions"));
                }
                Ok(Self::Noul {
                    instructions: instructions.clone(),
                    criteria: criteria.clone(),
                })
            }
            Self::Choice {
                instructions,
                criteria,
            } => {
                if instructions.trim().is_empty() {
                    return Err(format!("question {qid:?} requires non-empty instructions"));
                }
                let cleaned: BTreeMap<String, String> = criteria
                    .iter()
                    .filter_map(|(k, v)| {
                        let key = k.trim();
                        if key.is_empty() {
                            None
                        } else {
                            Some((key.to_owned(), v.clone()))
                        }
                    })
                    .collect();
                if cleaned.len() < 2 {
                    return Err(format!(
                        "choice question {qid:?} requires at least 2 options"
                    ));
                }
                Ok(Self::Choice {
                    instructions: instructions.clone(),
                    criteria: cleaned,
                })
            }
            Self::Score {
                instructions,
                criteria,
            } => {
                if instructions.trim().is_empty() {
                    return Err(format!("question {qid:?} requires non-empty instructions"));
                }
                let cleaned: Vec<String> = criteria
                    .iter()
                    .map(|item| item.trim().to_owned())
                    .filter(|item| !item.is_empty())
                    .collect();
                if cleaned.len() < 2 {
                    return Err(format!("score question {qid:?} requires at least 2 levels"));
                }
                Ok(Self::Score {
                    instructions: instructions.clone(),
                    criteria: cleaned,
                })
            }
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum WireQuestion<'a> {
    Noul {
        instructions: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        criteria: &'a Option<BTreeMap<String, String>>,
    },
    Choice {
        instructions: &'a str,
        criteria: &'a BTreeMap<String, String>,
    },
    Score {
        instructions: &'a str,
        criteria: &'a [String],
    },
}

impl Serialize for Question {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Self::Noul {
                instructions,
                criteria,
            } => WireQuestion::Noul {
                instructions,
                criteria,
            },
            Self::Choice {
                instructions,
                criteria,
            } => WireQuestion::Choice {
                instructions,
                criteria,
            },
            Self::Score {
                instructions,
                criteria,
            } => WireQuestion::Score {
                instructions,
                criteria,
            },
        };
        wire.serialize(serializer)
    }
}

#[derive(Deserialize)]
struct RawQuestionSpec {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    instructions: String,
    #[serde(default)]
    criteria: Option<serde_json::Value>,
    #[serde(default)]
    options: Option<Vec<String>>,
    #[serde(default)]
    levels: Option<Vec<String>>,
}

impl<'de> Deserialize<'de> for Question {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawQuestionSpec::deserialize(deserializer)?;
        match raw.kind.as_str() {
            "noul" => {
                let criteria = parse_optional_string_map(raw.criteria);
                Ok(Self::Noul {
                    instructions: raw.instructions,
                    criteria,
                })
            }
            "choice" => {
                let criteria = if let Some(map) = parse_optional_string_map(raw.criteria) {
                    map
                } else if let Some(opts) = raw.options {
                    opts.into_iter().map(|o| (o, String::new())).collect()
                } else {
                    return Err(serde::de::Error::custom(
                        "choice question requires 'criteria' map or 'options' list",
                    ));
                };
                Ok(Self::Choice {
                    instructions: raw.instructions,
                    criteria,
                })
            }
            "score" => {
                let criteria = if let Some(levels) = parse_optional_string_vec(raw.criteria) {
                    levels
                } else if let Some(levels) = raw.levels {
                    levels
                } else {
                    return Err(serde::de::Error::custom(
                        "score question requires 'criteria' or 'levels' list",
                    ));
                };
                Ok(Self::Score {
                    instructions: raw.instructions,
                    criteria,
                })
            }
            other => Err(serde::de::Error::custom(format!(
                "unsupported question type {other:?}"
            ))),
        }
    }
}

fn parse_optional_string_map(val: Option<serde_json::Value>) -> Option<BTreeMap<String, String>> {
    let serde_json::Value::Object(map) = val? else {
        return None;
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let text = match v {
            serde_json::Value::String(s) => s,
            other => other.to_string(),
        };
        out.insert(k, text);
    }
    Some(out)
}

fn parse_optional_string_vec(val: Option<serde_json::Value>) -> Option<Vec<String>> {
    let serde_json::Value::Array(items) = val? else {
        return None;
    };
    Some(
        items
            .into_iter()
            .map(|v| match v {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            })
            .collect(),
    )
}

/// Validate a map of questions into canonical wire format.
pub fn normalize_questions(
    questions: &BTreeMap<String, Question>,
) -> Result<BTreeMap<String, Question>, String> {
    if questions.is_empty() {
        return Err("questions must be a non-empty object".to_owned());
    }
    let mut normalized = BTreeMap::new();
    for (qid, spec) in questions {
        if qid.trim().is_empty() {
            return Err("question IDs must be non-empty strings".to_owned());
        }
        normalized.insert(qid.clone(), spec.validate(qid)?);
    }
    Ok(normalized)
}

/// Normalized request evaluated against OpenRouter or Gemini Decisions API.
#[derive(Debug, Clone, Default)]
pub struct DecisionRequest {
    pub questions: BTreeMap<String, Question>,
    pub text: String,
    pub media_paths: Vec<PathBuf>,
    pub provider: Option<Provider>,
    pub model: Option<String>,
    pub timeout_ms: Option<u64>,
}

/// Polymorphic calibrated answer value (`bool` for `noul`, `String` for `choice`, `f64` for `score`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AnswerValue {
    Bool(bool),
    Text(String),
    Score(f64),
}

/// Normalized calibrated answer for a single question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: AnswerValue,
    pub probabilities: BTreeMap<String, f64>,
    pub confidence: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legend: Option<BTreeMap<String, String>>,
}

impl Answer {
    /// Extract a boolean value if this is a `noul` answer.
    pub fn as_bool(&self) -> Option<bool> {
        match self.value {
            AnswerValue::Bool(b) => Some(b),
            _ => None,
        }
    }

    /// Extract the chosen label if this is a `choice` answer.
    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            AnswerValue::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Extract the numeric score if this is a `score` answer.
    pub fn as_score(&self) -> Option<f64> {
        match self.value {
            AnswerValue::Score(v) => Some(v),
            _ => None,
        }
    }
}

/// Normalized response from a Decisions API call (errors are returned as `ok: false`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionResponse {
    pub ok: bool,
    pub provider: Provider,
    pub model: String,
    pub latency_ms: u64,
    pub cost_usd: Option<f64>,
    pub input_tokens: Option<u64>,
    pub answers: BTreeMap<String, Answer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub offline: bool,
}

const fn is_false(val: &bool) -> bool {
    !*val
}
