//! Typed data models for spawn-time `decide route` (`route.v1`).

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Ordered effort / capability tier (strictly monotonic for upward-only clamping).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Low,
    Medium,
    High,
    XHigh,
}

impl Tier {
    /// Wire string representation (`"low"`, `"medium"`, `"high"`, `"xhigh"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
        }
    }

    /// Case-insensitive parser returning `Option<Tier>`.
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "xhigh" | "extra-high" | "extra_high" => Some(Self::XHigh),
            _ => None,
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Tier {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s).ok_or_else(|| {
            format!("invalid tier {s:?}; expected 'low', 'medium', 'high', or 'xhigh'")
        })
    }
}

/// Candidate playbook descriptor loaded from `route-manifest.json`, directory, or built-ins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookSpec {
    pub id: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub globs: Vec<String>,
}

/// Per-playbook relevance score (`0.0..=3.0`) emitted for observability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlaybookScore {
    pub id: String,
    pub score: f64,
}

/// Execution backend that produced a `RouteResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteBackend {
    OpenrouterDecisions,
    OfflineRust,
}

/// Runtime options for `route_atom`.
#[derive(Debug, Clone, Default)]
pub struct RouteOptions {
    pub role: Option<String>,
    /// Optional explicit trusted context matching conditional `when` pool entries (e.g. `plan`, `cross`).
    pub context: Option<String>,
    pub paths: Vec<String>,
    pub requested_tier: Option<Tier>,
    pub manifest_path: Option<PathBuf>,
    pub playbooks_dir: Option<PathBuf>,
    pub roles_path: Option<PathBuf>,
    pub max_playbooks: Option<usize>,
    pub min_score: Option<f64>,
    pub model: Option<String>,
    pub timeout_ms: Option<u64>,
    pub offline: bool,
}

/// Typed `route.v1` spawn-time routing decision emitted by `decide route`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteResult {
    pub ok: bool,
    pub schema: String,
    pub selected_playbooks: Vec<String>,
    pub mcp_profile: String,
    pub recommended_tier: Tier,
    pub risk_flags: Vec<String>,
    pub floor_applied: bool,
    pub backend: RouteBackend,
    pub model: Option<String>,
    pub fallback_used: bool,
    pub offline: bool,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub playbook_scores: Option<Vec<PlaybookScore>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
