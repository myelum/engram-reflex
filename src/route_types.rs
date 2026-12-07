//! Typed data models for spawn-time `decide route` (`route.v1`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::sha256::Sha256;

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

/// Non-serialized, content-bound trust boundary for preloaded catalogs passed to
/// `route_with_catalogs`.
///
/// Any `PlaybookSpec` or `RolesCatalog` produced by `serde::Deserialize` defaults to `Untrusted`,
/// and any external mutation of egress-bearing fields (`id`, `description`, `tags`, `globs`,
/// `roles`, `aliases`) invalidates the embedded SHA-256 content digest so `is_egress_allowed()`
/// fails closed to offline execution with zero sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CatalogProvenance {
    #[default]
    Untrusted,
    Verified([u8; 32]),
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
    pub(crate) no_egress_reason: Option<String>,
    /// Unforgeable provenance marker; `Deserialize` always resets to `Untrusted`.
    #[serde(skip)]
    pub(crate) provenance: CatalogProvenance,
}

impl PlaybookSpec {
    /// Return any `.engram/no-egress` sentinel reason recorded when loading this playbook.
    pub fn no_egress_reason(&self) -> Option<&str> {
        self.no_egress_reason.as_deref()
    }

    /// Return `true` only when constructed by a verified crate loader, unmodified since loading,
    /// and free of any `.engram/no-egress` sentinel block.
    pub fn is_egress_allowed(&self) -> bool {
        self.no_egress_reason.is_none()
            && self.provenance == CatalogProvenance::Verified(self.content_digest())
    }

    pub(crate) fn new_verified(
        id: String,
        description: String,
        tags: Vec<String>,
        globs: Vec<String>,
        no_egress_reason: Option<String>,
    ) -> Self {
        let mut spec = Self {
            id,
            description,
            tags,
            globs,
            no_egress_reason,
            provenance: CatalogProvenance::Untrusted,
        };
        spec.mark_verified();
        spec
    }

    pub(crate) fn mark_verified(&mut self) {
        self.provenance = CatalogProvenance::Verified(self.content_digest());
    }

    pub(crate) fn content_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update_len_prefixed(b"engram-reflex:playbook-spec:v1");
        h.update_len_prefixed(self.id.as_bytes());
        h.update_len_prefixed(self.description.as_bytes());
        h.update_u64(u64::try_from(self.tags.len()).unwrap_or(u64::MAX));
        for tag in &self.tags {
            h.update_len_prefixed(tag.as_bytes());
        }
        h.update_u64(u64::try_from(self.globs.len()).unwrap_or(u64::MAX));
        for glob in &self.globs {
            h.update_len_prefixed(glob.as_bytes());
        }
        h.finalize()
    }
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

/// Parsed `roles.json` configuration for fail-closed upward floor clamping.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RolesCatalog {
    #[serde(default)]
    pub roles: BTreeMap<String, RoleEntry>,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    /// Distinguishes an absent default roles file from a loaded catalog; never deserialized.
    #[serde(skip)]
    pub(crate) absent: bool,
    /// Preserved zero-egress sentinel reason discovered when loading this catalog (P1-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) no_egress_reason: Option<String>,
    /// Unforgeable provenance marker; `Deserialize` always resets to `Untrusted`.
    #[serde(skip)]
    pub(crate) provenance: CatalogProvenance,
}

impl RolesCatalog {
    /// Construct an absent-catalog marker (triggers fail-closed conservative `Tier::High` floor).
    pub fn absent() -> Self {
        let mut catalog = Self {
            roles: BTreeMap::new(),
            aliases: BTreeMap::new(),
            absent: true,
            no_egress_reason: None,
            provenance: CatalogProvenance::Untrusted,
        };
        catalog.mark_verified();
        catalog
    }

    /// Return `true` when this catalog was loaded (not an absent default file).
    pub const fn is_loaded(&self) -> bool {
        !self.absent
    }

    /// Return `true` when this catalog represents an absent default `roles.json`.
    pub const fn is_absent(&self) -> bool {
        self.absent
    }

    /// Return any `.engram/no-egress` sentinel reason recorded when loading this catalog.
    pub fn no_egress_reason(&self) -> Option<&str> {
        self.no_egress_reason.as_deref()
    }

    /// Return `true` only when constructed by a verified crate loader, unmodified since loading,
    /// and free of any `.engram/no-egress` sentinel block.
    pub fn is_egress_allowed(&self) -> bool {
        self.no_egress_reason.is_none()
            && self.provenance == CatalogProvenance::Verified(self.content_digest())
    }

    pub(crate) fn mark_verified(&mut self) {
        self.provenance = CatalogProvenance::Verified(self.content_digest());
    }

    pub(crate) fn content_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update_len_prefixed(b"engram-reflex:roles-catalog:v1");
        h.update_u8(u8::from(self.absent));
        h.update_u64(u64::try_from(self.roles.len()).unwrap_or(u64::MAX));
        for (name, entry) in &self.roles {
            h.update_len_prefixed(name.as_bytes());
            h.update_u8(u8::from(entry.edits));
            h.update_u64(u64::try_from(entry.pool.len()).unwrap_or(u64::MAX));
            for pool_entry in &entry.pool {
                h.update_len_prefixed(pool_entry.effort.as_bytes());
                match &pool_entry.when {
                    Some(when_clause) => {
                        h.update_u8(1);
                        h.update_len_prefixed(when_clause.as_bytes());
                    }
                    None => h.update_u8(0),
                }
            }
            h.update_u64(u64::try_from(entry.efforts.len()).unwrap_or(u64::MAX));
            for effort in &entry.efforts {
                h.update_len_prefixed(effort.as_bytes());
            }
        }
        h.update_u64(u64::try_from(self.aliases.len()).unwrap_or(u64::MAX));
        for (alias, target) in &self.aliases {
            h.update_len_prefixed(alias.as_bytes());
            h.update_len_prefixed(target.as_bytes());
        }
        h.finalize()
    }

    /// Strictly validate that `roles.json` is non-empty, all pool/effort tiers are valid,
    /// and every alias resolves to a defined role.
    pub fn validate(&self) -> Result<(), String> {
        if self.absent {
            if !self.roles.is_empty() || !self.aliases.is_empty() {
                return Err(
                    "invalid roles.json: absent catalog cannot contain roles or aliases".to_owned(),
                );
            }
            if self.provenance != CatalogProvenance::Verified(self.content_digest()) {
                return Err("invalid roles.json: untrusted absent catalog marker".to_owned());
            }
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
