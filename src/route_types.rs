//! Typed data models for spawn-time `decide route` (`route.v1`).

use std::collections::BTreeMap;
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
    /// Preserved zero-egress sentinel reason discovered when loading this catalog (P1-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_egress_reason: Option<String>,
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

const fn is_false(value: &bool) -> bool {
    !*value
}

/// Parsed `roles.json` configuration for fail-closed upward floor clamping.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RolesCatalog {
    #[serde(default)]
    pub roles: BTreeMap<String, RoleEntry>,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    /// Distinguishes an absent default roles file from a loaded catalog.
    #[serde(default, skip_serializing_if = "is_false")]
    pub absent: bool,
    /// Preserved zero-egress sentinel reason discovered when loading this catalog (P1-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_egress_reason: Option<String>,
}

impl RolesCatalog {
    /// Construct an absent-catalog marker (triggers fail-closed conservative `Tier::High` floor).
    pub fn absent() -> Self {
        Self {
            roles: BTreeMap::new(),
            aliases: BTreeMap::new(),
            absent: true,
            no_egress_reason: None,
        }
    }

    /// Return `true` when this catalog was loaded (not an absent default file).
    pub const fn is_loaded(&self) -> bool {
        !self.absent
    }

    /// Strictly validate that `roles.json` is non-empty, all pool/effort tiers are valid,
    /// and every alias resolves to a defined role.
    pub fn validate(&self) -> Result<(), String> {
        if self.absent {
            return Ok(());
        }
        if self.roles.is_empty() {
            return Err("invalid roles.json: 'roles' map must be non-empty".to_owned());
        }
        for (role_name, entry) in &self.roles {
            if entry.pool.is_empty() {
                return Err(format!(
                    "invalid roles.json: role {role_name:?} must have at least one pool entry"
                ));
            }
            for pool_entry in &entry.pool {
                if Tier::parse_str(&pool_entry.effort).is_none() {
                    return Err(format!(
                        "invalid roles.json: role {role_name:?} has unrecognized pool effort {:?}",
                        pool_entry.effort
                    ));
                }
                if let Some(when_clause) = &pool_entry.when
                    && when_clause.trim().is_empty()
                {
                    return Err(format!(
                        "invalid roles.json: role {role_name:?} has empty 'when' condition"
                    ));
                }
            }
            for effort in &entry.efforts {
                if Tier::parse_str(effort).is_none() {
                    return Err(format!(
                        "invalid roles.json: role {role_name:?} has unrecognized effort {effort:?}"
                    ));
                }
            }
        }
        for (alias, target) in &self.aliases {
            if !self.roles.contains_key(target) {
                return Err(format!(
                    "invalid roles.json: alias {alias:?} points to unknown role {target:?}"
                ));
            }
        }
        Ok(())
    }
}

/// Single role definition inside `roles.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RoleEntry {
    #[serde(default)]
    pub edits: bool,
    #[serde(default)]
    pub pool: Vec<RolePoolEntry>,
    #[serde(default)]
    pub efforts: Vec<String>,
}

/// Model pool entry inside a role definition.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RolePoolEntry {
    #[serde(default)]
    pub effort: String,
    #[serde(default)]
    pub when: Option<String>,
}
