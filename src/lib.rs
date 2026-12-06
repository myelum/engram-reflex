#![forbid(unsafe_code)]
//! `engram_reflex` — Fast, zero-unsafe System-1 Decisions API client and workflows.
//!
//! Exposes a clean library surface (`Config`, `Client`, `Question`, `DecisionRequest`,
//! `DecisionResponse`, `Answer`, and workflows `rerank_engram`, `triage_memory`,
//! `review_risk`, `check_ui`) so host binaries like `engram` or `agent-hooks` can
//! embed calibrated System-1 routing directly without subprocess overhead.

pub mod client;
pub mod config;
pub mod envelope;
pub mod media;
pub mod rerank;
pub mod secret;
pub mod types;
mod wire;
pub mod workflows;

pub use client::{Client, GEMINI_URL, OPENROUTER_URL};
pub use config::{
    Config, DECIDE_BASE_URL_ENV, DECIDE_OFFLINE_ENV, DEFAULT_CONFIG_PATH, DEFAULT_SECRETS_FILE,
    ENGRAM_RERANK_OFFLINE_ENV, NO_EGRESS_SENTINEL, Provider, find_no_egress_sentinel,
    is_offline_env, is_truthy_flag, offline_env_reason_with_env, validate_base_url,
};
pub use envelope::{
    ENGRAM_ENVELOPE_VERSION, is_protected_memory, is_protected_tag, validate_engram_envelope,
};
pub use media::{ContentBlock, MAX_MEDIA_BYTES, MAX_PDF_BYTES, build_media_block};
pub use rerank::{
    MAX_MEMORY_SNIPPET_CHARS, MemoryScore, RerankDryRunStats, RerankResult, RerankStats,
    rerank_engram,
};
pub use secret::{SecretString, expand_tilde, expand_tilde_with_env, load_api_key, redact_secrets};
pub use types::{
    Answer, AnswerValue, DecisionRequest, DecisionResponse, Question, normalize_questions,
};
pub use workflows::{
    CheckUiResponse, MAX_DIFF_CHARS, ReviewRiskResponse, WorkflowOptions, check_ui, review_risk,
    triage_memory,
};
