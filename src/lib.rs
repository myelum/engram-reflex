#![forbid(unsafe_code)]
//! `engram_reflex` — Fast, zero-unsafe System-1 Decisions API client and workflows.
//!
//! Exposes a clean library surface (`Config`, `Client`, `Question`, `DecisionRequest`,
//! `DecisionResponse`, `Answer`, and workflows `rerank_engram`, `triage_memory`,
//! `review_risk`, `check_ui`) so host binaries like `engram` or `agent-hooks` can
//! embed calibrated System-1 routing directly without subprocess overhead.

pub mod batch_preflight;
pub mod batch_preflight_types;
mod cargo_ffi_rules;
mod cargo_ffi_scan;
pub mod client;
mod client_http;
pub mod config;
pub mod egress;
pub mod envelope;
pub mod extract;
pub mod extract_offline;
mod extract_pr_offline;
pub mod extract_schema;
pub mod media;
pub mod param_profiles;
pub mod rerank;
pub mod route;
mod route_builtins;
pub mod route_catalog;
pub mod route_offline;
pub mod route_types;
mod rust_diff_lexer;
mod rust_diff_string;
mod rust_diff_tokens;
mod rust_foreign_block;
mod rust_foreign_items;
mod rust_foreign_macro;
pub mod secret;
mod sha256;
mod toml_scan;
pub mod types;
mod unicode_xid;
pub mod visual_check;
mod wire;
pub mod workflows;

pub use batch_preflight::{
    BATCH_PREFLIGHT_SCHEMA, BatchPreflightOptions, BatchPreflightResult, BatchRerankSection,
    BatchRerankStats, BatchRouteSection, DEFAULT_BATCH_RERANK_MIN_SCORE, DEFAULT_BATCH_TIMEOUT_MS,
    DEFAULT_BATCH_TOP_K, batch_preflight, batch_preflight_with_catalogs,
};
pub use client::{Client, FailoverDecision, GEMINI_URL, OPENROUTER_URL};
pub use config::{
    Config, DECIDE_BASE_URL_ENV, DECIDE_OFFLINE_ENV, DEFAULT_CONFIG_PATH, DEFAULT_SECRETS_FILE,
    ENGRAM_RERANK_OFFLINE_ENV, NO_EGRESS_SENTINEL, Provider, SentinelCheck,
    check_no_egress_sentinel, find_no_egress_sentinel, is_offline_env, is_truthy_flag,
    offline_env_reason_with_env, validate_base_url,
};
pub use egress::{
    DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DECIDE_CUSTOM_API_KEY_ENV, ParsedUrl, is_custom_gateway_url,
    is_loopback_host, is_trusted_openrouter_host, parse_http_url, validate_base_url_with_policy,
};
pub use envelope::{
    ENGRAM_ENVELOPE_VERSION, is_protected_memory, is_protected_tag, validate_engram_envelope,
};
pub use extract::{
    DEFAULT_EXTRACT_TIMEOUT_MS, ExtractBackend, ExtractOptions, ExtractResult, ExtractSchema,
    ExtractedData, FailureV1, MAX_EXTRACT_INPUT_CHARS, MAX_EXTRACT_RAW_BYTES, PrV1, extract,
    json_schema_for, parse_strict_data,
};
pub use extract_offline::{extract_failure_v1_offline, extract_pr_v1_offline, strip_ansi};
pub use media::{ContentBlock, MAX_MEDIA_BYTES, MAX_PDF_BYTES, build_media_block};
pub use param_profiles::{
    DECIDE_EXTRACT_MODEL_ENV, DECIDE_RERANK_MODEL_ENV, DECIDE_ROUTE_MODEL_ENV,
    DEFAULT_EXTRACT_FALLBACK_MODEL, DEFAULT_EXTRACT_MODEL, DEFAULT_RERANK_FALLBACK_MODEL,
    DEFAULT_RERANK_MODEL, DEFAULT_ROUTE_FALLBACK_MODEL, DEFAULT_ROUTE_MODEL, ModelParamProfile,
    OPENROUTER_CHAT_URL, ProviderRouting, ReasoningConfig, ReasoningPolicy, ZdrChatPayload,
    build_zdr_chat_payload, derive_chat_completions_url, resolve_env_model_with,
};
pub use rerank::{
    MAX_MEMORY_SNIPPET_CHARS, MemoryScore, RerankDryRunStats, RerankResult, RerankStats,
    rerank_engram,
};
pub use route::{
    DEFAULT_ROUTE_MIN_SCORE, DEFAULT_ROUTE_TIMEOUT_MS, MAX_ROUTE_BRIEF_BYTES,
    MAX_SELECTED_PLAYBOOKS, NOUL_RISK_THRESHOLD, PlaybookScore, PlaybookSpec, RouteBackend,
    RouteOptions, RouteResult, Tier, route_atom, route_with_catalogs,
};
pub use route_offline::{
    ClampContext, DEFAULT_PLAYBOOKS_DIR, DEFAULT_ROLES_PATH, RoleEntry, RolePoolEntry,
    RolesCatalog, builtin_playbooks, clamp_tier_upward, detect_deterministic_risk_flags,
    load_playbooks, load_roles_catalog, score_playbooks_offline, select_mcp_profile,
};
pub use secret::{
    SecretString, expand_tilde, expand_tilde_with_env, load_api_key, redact_secrets,
    scrub_home_paths, scrub_home_paths_with_env,
};
pub use types::{
    Answer, AnswerValue, DecisionRequest, DecisionResponse, Question, normalize_questions,
};
pub use visual_check::{
    DEFAULT_VISUAL_CHECK_THRESHOLD, DEFAULT_VISUAL_CHECK_TIMEOUT_MS, DEFAULT_VISUAL_CHECKS,
    VISUAL_CHECK_MODEL, VISUAL_CHECK_SCHEMA, VisualCheckDetail, VisualCheckError,
    VisualCheckOptions, VisualCheckResult, visual_check,
};
pub use workflows::{
    CheckUiResponse, MAX_DIFF_CHARS, ReviewRiskResponse, WorkflowOptions, check_ui, review_risk,
    triage_memory,
};
