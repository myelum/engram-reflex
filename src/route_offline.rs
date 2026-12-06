//! Deterministic offline BM25+tag scorer, risk-flag scanner, and fail-closed `roles.json`
//! upward-only tier floor clamping for `decide route`.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::egress::check_no_egress_sentinel;
use crate::route::{PlaybookScore, PlaybookSpec, RouteOptions, Tier};
pub use crate::route_catalog::{
    DEFAULT_PLAYBOOKS_DIR, DEFAULT_ROLES_PATH, RoleEntry, RolePoolEntry, RolesCatalog,
    builtin_playbooks, load_playbooks, load_roles_catalog,
};
use crate::secret::expand_tilde;

const STOP_WORDS: [&str; 24] = [
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "into", "is", "it", "of",
    "on", "or", "that", "the", "this", "to", "update", "use", "with",
];

const SECURITY_TERMS: [&str; 17] = [
    "security",
    "auth",
    "credential",
    "secret",
    "cve",
    "threat-model",
    "sandbox",
    "no-egress",
    "egress",
    "cargo deny",
    ".github/workflows",
    "sha_pinning",
    "privilege",
    "traversal",
    "symlink",
    "reparse",
    "toctou",
];

const DATA_SAFETY_TERMS: [&str; 14] = [
    "data-safety",
    "data_safety",
    "durable_replace",
    "sqlite",
    "wal",
    "migration",
    "quarantine",
    "corrupt",
    "fsync",
    "atomic",
    "drafts/",
    "hex_patch",
    "data loss",
    "irreversible",
];

const WINDOWS_TERMS: [&str; 11] = [
    "windows",
    "win32",
    "ntfs",
    "winvm",
    "_windows.rs",
    "filerename",
    "junction",
    "msvc",
    "sharing_violation",
    "os error 32",
    "windows_sys",
];

const NAVO_FS_TERMS: [&str; 3] = ["navo-fs", "navo_fs", "crates/navo-fs"];

const UNSAFE_FFI_TERMS: [&str; 6] = [
    "unsafe {",
    "unsafe fn",
    "unsafe ffi",
    "extern \"c\"",
    "extern \"system\"",
    "windows-sys",
];

/// Inspect all file, directory, and target paths inside `RouteOptions` for `.engram/no-egress`
/// at the public library boundary (P1-1), failing closed on indeterminate filesystem errors.
pub(crate) fn check_route_options_no_egress(opts: &RouteOptions) -> Option<String> {
    for path in [&opts.manifest_path, &opts.playbooks_dir, &opts.roles_path]
        .into_iter()
        .flatten()
    {
        let expanded = expand_tilde(&path.to_string_lossy());
        if let Some(reason) = check_no_egress_sentinel(&expanded).offline_reason() {
            return Some(reason);
        }
    }
    for raw_target in &opts.paths {
        let expanded = expand_tilde(raw_target);
        if let Some(reason) = check_no_egress_sentinel(&expanded).offline_reason() {
            return Some(reason);
        }
    }
    None
}

/// Deterministic BM25 + tag/glob scorer returning scores on the `0.0..=3.0` scale.
pub fn score_playbooks_offline(
    brief: &str,
    paths: &[String],
    playbooks: &[PlaybookSpec],
) -> Vec<PlaybookScore> {
    if playbooks.is_empty() {
        return Vec::new();
    }
    let query_text = if paths.is_empty() {
        brief.to_owned()
    } else {
        format!("{brief} {}", paths.join(" "))
    };
    let query_terms = tokenize(&query_text);
    let query_lower = query_text.to_ascii_lowercase();
    if query_terms.is_empty() {
        return playbooks
            .iter()
            .map(|p| PlaybookScore {
                id: p.id.clone(),
                score: 0.0,
            })
            .collect();
    }

    let docs: Vec<Vec<String>> = playbooks.iter().map(playbook_doc_terms).collect();
    let n = docs.len() as f64;
    let avg_dl = (docs.iter().map(Vec::len).sum::<usize>() as f64 / n).max(1.0);
    let mut df: HashMap<String, usize> = HashMap::new();
    for doc in &docs {
        for term in doc.iter().collect::<HashSet<_>>() {
            *df.entry(term.clone()).or_insert(0) += 1;
        }
    }

    let unique_query: BTreeSet<String> = query_terms.into_iter().collect();
    playbooks
        .iter()
        .zip(docs.iter())
        .map(|(pb, doc)| {
            let mut raw = bm25_doc_score(&unique_query, doc, &df, n, avg_dl);
            if query_lower.contains(&pb.id.to_ascii_lowercase()) {
                raw += 5.0;
            }
            if pb
                .globs
                .iter()
                .any(|g| glob_hint_matches(g, paths, &query_lower))
            {
                raw += 3.0;
            }
            let normalized = ((raw / (raw + 4.5)) * 3.0).clamp(0.0, 3.0);
            PlaybookScore {
                id: pb.id.clone(),
                score: (normalized * 1000.0).round() / 1000.0,
            }
        })
        .collect()
}

fn playbook_doc_terms(pb: &PlaybookSpec) -> Vec<String> {
    let mut terms = tokenize(&pb.id);
    terms.extend(tokenize(&pb.id));
    terms.extend(tokenize(&pb.description));
    for tag in &pb.tags {
        terms.extend(tokenize(tag));
        terms.extend(tokenize(tag));
    }
    terms
}

fn bm25_doc_score(
    query: &BTreeSet<String>,
    doc: &[String],
    df: &HashMap<String, usize>,
    n: f64,
    avg_dl: f64,
) -> f64 {
    let dl = doc.len() as f64;
    let mut tf_map: HashMap<&str, usize> = HashMap::new();
    for t in doc {
        *tf_map.entry(t.as_str()).or_insert(0) += 1;
    }
    let k1 = 1.5_f64;
    let b = 0.75_f64;
    let n_eff = n.max(12.0);
    let mut score = 0.0_f64;
    for q in query {
        let tf = *tf_map.get(q.as_str()).unwrap_or(&0) as f64;
        if tf > 0.0 {
            let doc_freq = *df.get(q).unwrap_or(&0) as f64;
            let idf = ((n_eff - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
            let denom = tf + k1 * (1.0 - b + b * (dl / avg_dl));
            score += idf * (tf * (k1 + 1.0)) / denom;
        }
    }
    score
}

/// Deterministically scan `brief`, `paths`, and `role` for high-safety domain flags.
pub fn detect_deterministic_risk_flags(
    brief: &str,
    paths: &[String],
    role: Option<&str>,
) -> BTreeSet<String> {
    let mut combined = brief.to_ascii_lowercase();
    for p in paths {
        combined.push(' ');
        combined.push_str(&p.to_ascii_lowercase());
    }
    if let Some(r) = role {
        combined.push(' ');
        combined.push_str(&r.to_ascii_lowercase());
    }

    let mut flags = BTreeSet::new();
    if SECURITY_TERMS.iter().any(|k| combined.contains(k)) {
        flags.insert("security".to_owned());
    }
    if DATA_SAFETY_TERMS.iter().any(|k| combined.contains(k)) {
        flags.insert("data-safety".to_owned());
    }
    if WINDOWS_TERMS.iter().any(|k| combined.contains(k)) {
        flags.insert("windows".to_owned());
    }
    if NAVO_FS_TERMS.iter().any(|k| combined.contains(k)) {
        flags.insert("navo-fs".to_owned());
    }
    if UNSAFE_FFI_TERMS.iter().any(|k| combined.contains(k)) {
        flags.insert("unsafe-ffi".to_owned());
    }
    flags
}

/// Context parameters for fail-closed upward-only tier floor clamping.
pub struct ClampContext<'a> {
    pub role: Option<&'a str>,
    pub requested_tier: Option<Tier>,
    pub context: Option<&'a str>,
    pub brief: &'a str,
    pub risk_flags: &'a BTreeSet<String>,
}

/// Apply fail-closed upward-only tier floor clamping using `roles.json`, conditional `when`
/// pool entries, and active risk flags.
pub fn clamp_tier_upward(
    roles: &RolesCatalog,
    ctx: &ClampContext<'_>,
) -> Result<(Tier, bool), String> {
    roles.validate()?;
    let has_safety_floor = ctx.risk_flags.iter().any(|flag| {
        matches!(
            flag.as_str(),
            "security"
                | "data-safety"
                | "windows"
                | "navo-fs"
                | "unsafe-ffi"
                | "elevated_safety_risk"
                | "requires_winvm"
                | "safety_unverified"
        )
    });

    if !roles.is_loaded() {
        let base = ctx.requested_tier.unwrap_or(Tier::High);
        return Ok((base.max(Tier::High), true));
    }

    let raw_role = ctx
        .role
        .map(|r| r.trim().to_ascii_lowercase())
        .filter(|r| !r.is_empty());
    let canonical_role = match raw_role.as_deref() {
        Some(r) => {
            let resolved = roles
                .aliases
                .get(r)
                .map(|target| target.to_ascii_lowercase())
                .unwrap_or_else(|| r.to_owned());
            if !roles.roles.contains_key(&resolved) {
                return Err(format!("unknown role or alias {r:?} in roles.json"));
            }
            Some(resolved)
        }
        None => None,
    };

    let role_entry = canonical_role
        .as_deref()
        .and_then(|name| roles.roles.get(name));

    let role_default = role_entry
        .and_then(|entry| {
            entry
                .pool
                .iter()
                .find(|p| p.when.is_none())
                .or_else(|| entry.pool.first())
        })
        .and_then(|p| Tier::parse_str(&p.effort))
        .unwrap_or(Tier::Medium);

    let role_min_effort = role_entry
        .and_then(|entry| {
            entry
                .efforts
                .iter()
                .filter_map(|e| Tier::parse_str(e))
                .min()
        })
        .unwrap_or(role_default);

    let mut floor = role_default.max(role_min_effort);
    let mut conditional_matched = false;
    if let Some(entry) = role_entry {
        for pool_entry in &entry.pool {
            if let Some(when_clause) = pool_entry.when.as_deref()
                && matches_when_clause(
                    when_clause,
                    raw_role.as_deref(),
                    ctx.context,
                    ctx.brief,
                    has_safety_floor,
                )
                && let Some(tier) = Tier::parse_str(&pool_entry.effort)
            {
                floor = floor.max(tier);
                conditional_matched = true;
            }
        }
    }

    let is_elevated_role = matches!(
        raw_role.as_deref(),
        Some("architect" | "reviewer-cross" | "reviewer-senior" | "security")
    ) || matches!(canonical_role.as_deref(), Some("architect"));
    if is_elevated_role || has_safety_floor {
        floor = floor.max(Tier::High);
    }

    let base = ctx.requested_tier.unwrap_or(role_default);
    let clamped = base.max(floor);
    let floor_applied =
        clamped > base || has_safety_floor || is_elevated_role || conditional_matched;
    Ok((clamped, floor_applied))
}

fn matches_when_clause(
    when_clause: &str,
    raw_role: Option<&str>,
    explicit_context: Option<&str>,
    brief: &str,
    has_safety_floor: bool,
) -> bool {
    let clause = when_clause.trim().to_ascii_lowercase();
    if clause.is_empty() {
        // Fail conservative on empty condition rather than silently dropping a floor.
        return true;
    }
    if let Some(ctx) = explicit_context
        && ctx.trim().eq_ignore_ascii_case(&clause)
    {
        return true;
    }
    let brief_lower = brief.to_ascii_lowercase();
    match clause.as_str() {
        "cross" => {
            has_safety_floor
                || matches!(raw_role, Some("reviewer-cross" | "reviewer-senior"))
                || brief_lower.contains("cross-model")
        }
        "plan" => {
            brief_lower.contains("pre-build plan")
                || brief_lower.contains("plan check")
                || brief_lower.contains("plan review")
        }
        // Unknown/unsupported `when` predicates fail conservative (apply the entry's floor)
        // so typos or new conditions can never silently downgrade a higher tier (P1-5).
        _ => true,
    }
}

/// Select the spawn-time MCP profile (`minimal`, `windows-vm`, `browser`, or `research`).
pub fn select_mcp_profile(
    brief: &str,
    role: Option<&str>,
    risk_flags: &BTreeSet<String>,
) -> String {
    if risk_flags.contains("windows") || risk_flags.contains("requires_winvm") {
        return "windows-vm".to_owned();
    }
    let lower = brief.to_ascii_lowercase();
    if matches!(role, Some("ui-builder" | "designer"))
        || lower.contains("playwright")
        || lower.contains("screenshot")
        || lower.contains("browser")
    {
        return "browser".to_owned();
    }
    if matches!(role, Some("researcher")) {
        return "research".to_owned();
    }
    "minimal".to_owned()
}

fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::to_ascii_lowercase)
        .filter(|tok| tok.len() >= 2 && !STOP_WORDS.contains(&tok.as_str()))
        .collect()
}

fn glob_hint_matches(glob: &str, paths: &[String], query_lower: &str) -> bool {
    let normalized = glob.trim().to_ascii_lowercase().replace('\\', "/");
    let segments: Vec<&str> = normalized
        .split('*')
        .map(|s| s.trim_matches('/'))
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }
    let matches_in = |haystack: &str| {
        let mut rest = haystack;
        for seg in &segments {
            let Some(pos) = rest.find(seg) else {
                return false;
            };
            rest = &rest[pos + seg.len()..];
        }
        true
    };
    paths
        .iter()
        .any(|p| matches_in(&p.to_ascii_lowercase().replace('\\', "/")))
        || matches_in(query_lower)
}
