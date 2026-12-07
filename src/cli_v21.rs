//! CLI argument definitions and dispatch for ELR v2.1 subcommands
//! (`batch-preflight` and `visual-check`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr as _;

use clap::Args;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use engram_reflex::secret::{expand_tilde, expand_tilde_path, scrub_home_paths};
use engram_reflex::{
    BatchPreflightOptions, Client, DEFAULT_VISUAL_CHECK_THRESHOLD, DEFAULT_VISUAL_CHECK_TIMEOUT_MS,
    DEFAULT_VISUAL_CHECKS, MAX_ROUTE_BRIEF_BYTES, Tier, VISUAL_CHECK_SCHEMA, VisualCheckError,
    VisualCheckOptions, VisualCheckResult, batch_preflight, check_no_egress_sentinel, visual_check,
};

use crate::cli::parse_kv_flag;
use crate::cli_io::{read_bounded_file, read_text_arg_bounded};

const MAX_BOOT_JSON_BYTES: usize = 4 * 1024 * 1024;
const ALLOWED_COMBINED_KEYS: [&str; 6] = ["boot", "brief", "role", "tier", "paths", "context"];

/// Arguments for single-call `decide batch-preflight`.
#[derive(Debug, Clone, Args)]
pub struct BatchPreflightCmdArgs {
    /// Path to Engram v1 boot JSON file, combined payload JSON file, or '-' for stdin
    #[arg(long)]
    pub boot_json: Option<String>,

    /// Task/atom brief text, @file, or inline text (optional if provided in stdin combined JSON)
    #[arg(long)]
    pub brief: Option<String>,

    /// Subagent role name or alias from roles.json (e.g. api-builder, reviewer, scout)
    #[arg(long)]
    pub role: Option<String>,

    /// Optional requested starting tier (`low`, `medium`, `high`, `xhigh`; clamped upward only)
    #[arg(long)]
    pub tier: Option<String>,

    /// Target file or crate path touched by the brief (repeatable)
    #[arg(long = "path")]
    pub paths: Vec<String>,

    /// Optional explicit trusted context for conditional `when` pool rules (e.g. `cross`, `plan`)
    #[arg(long)]
    pub context: Option<String>,

    /// Minimum relevance score (0..=3)
    #[arg(long)]
    pub min_score: Option<f64>,

    /// Minimum total hot memories to retain in filtered boot packet
    #[arg(long)]
    pub min_hot: Option<usize>,

    /// Path to roles.json floor specification (defaults to ~/.config/crew/roles.json)
    #[arg(long)]
    pub roles: Option<PathBuf>,

    /// Directory of markdown playbooks (defaults to ~/.agents/playbooks)
    #[arg(long)]
    pub playbooks_dir: Option<PathBuf>,

    /// Path to route-manifest.json or playbook catalog JSON
    #[arg(long)]
    pub manifest: Option<PathBuf>,

    /// Explicit OpenRouter Decisions model override (default: liquid/d1.3-ultra)
    #[arg(long)]
    pub model: Option<String>,

    /// Request timeout override in milliseconds (default: 600)
    #[arg(long)]
    pub timeout_ms: Option<u64>,
}

/// Arguments for opt-in closed-world `decide visual-check` (D928).
#[derive(Debug, Clone, Args)]
pub struct VisualCheckCmdArgs {
    /// Path to rendered UI screenshot image (e.g. PNG)
    #[arg(long)]
    pub image: PathBuf,

    /// Custom closed-world binary defect check: id=criteria (repeatable)
    #[arg(long)]
    pub check: Vec<String>,

    /// Defect probability threshold in 0.0..=1.0 (default: 0.5)
    #[arg(long, default_value_t = DEFAULT_VISUAL_CHECK_THRESHOLD)]
    pub threshold: f64,

    /// Request timeout override in milliseconds (default: 800)
    #[arg(long, default_value_t = DEFAULT_VISUAL_CHECK_TIMEOUT_MS)]
    pub timeout_ms: u64,
}

struct ResolvedBatchInput {
    boot: Value,
    brief: String,
    role: Option<String>,
    tier: Option<String>,
    paths: Vec<String>,
    context: Option<String>,
}

/// Execute `decide batch-preflight` and return its `batch_preflight.v1` JSON value.
pub fn run_batch_preflight(args: &BatchPreflightCmdArgs, client: &Client) -> Result<Value, String> {
    run_batch_preflight_inner(args, client).map_err(|err| scrub_home_paths(&err))
}

fn run_batch_preflight_inner(
    args: &BatchPreflightCmdArgs,
    client: &Client,
) -> Result<Value, String> {
    let resolved = load_batch_input(args)?;
    let requested_tier = match resolved.tier.as_deref() {
        Some(raw) => Some(Tier::from_str(raw)?),
        None => None,
    };
    let opts = BatchPreflightOptions {
        role: resolved.role,
        context: resolved.context,
        paths: resolved.paths,
        requested_tier,
        manifest_path: args.manifest.as_deref().map(expand_tilde_path),
        playbooks_dir: args.playbooks_dir.as_deref().map(expand_tilde_path),
        roles_path: args.roles.as_deref().map(expand_tilde_path),
        max_playbooks: None,
        min_score: args.min_score,
        min_hot: args.min_hot,
        top_k: None,
        model: args.model.clone(),
        timeout_ms: args.timeout_ms,
        offline: false,
    };
    let result = batch_preflight(client, &resolved.boot, &resolved.brief, &opts)?;
    serde_json::to_value(result)
        .map_err(|err| format!("failed to serialize batch-preflight JSON: {err}"))
}

/// Execute `decide visual-check` and return its `visual_check.v1` JSON value.
pub fn run_visual_check(args: &VisualCheckCmdArgs, client: &Client) -> Result<Value, String> {
    // Enforce zero-egress fail-closed immediately before reading keys, images, or sockets.
    if client.is_offline()
        || check_no_egress_sentinel(&expand_tilde_path(&args.image))
            .offline_reason()
            .is_some()
    {
        let blocked = visual_check(client, &args.image, &VisualCheckOptions::default());
        return serde_json::to_value(blocked)
            .map_err(|err| format!("failed to serialize visual-check JSON: {err}"));
    }

    let mut custom_checks = BTreeMap::new();
    for spec in &args.check {
        let (qid, criteria) = match parse_kv_flag(spec, "--check") {
            Ok(pair) => pair,
            Err(msg) => return serialize_visual_error("invalid_input", msg),
        };
        if DEFAULT_VISUAL_CHECKS
            .iter()
            .any(|(builtin, _)| *builtin == qid)
        {
            return serialize_visual_error(
                "invalid_input",
                format!("custom --check {qid:?} collides with built-in visual check"),
            );
        }
        if custom_checks.contains_key(&qid) {
            return serialize_visual_error(
                "invalid_input",
                format!("duplicate --check id: {qid:?}"),
            );
        }
        custom_checks.insert(qid, criteria);
    }
    let opts = VisualCheckOptions {
        custom_checks,
        threshold: args.threshold,
        timeout_ms: args.timeout_ms,
        offline: false,
    };
    let result = visual_check(client, &args.image, &opts);
    serde_json::to_value(result)
        .map_err(|err| format!("failed to serialize visual-check JSON: {err}"))
}

fn serialize_visual_error(code: &str, message: String) -> Result<Value, String> {
    let err_res = VisualCheckResult::Error {
        ok: false,
        schema: VISUAL_CHECK_SCHEMA.to_owned(),
        error: VisualCheckError {
            code: code.to_owned(),
            message: scrub_home_paths(&message),
        },
        offline: false,
        sockets_dialed: 0,
    };
    serde_json::to_value(err_res)
        .map_err(|err| format!("failed to serialize visual-check JSON: {err}"))
}

fn load_batch_input(args: &BatchPreflightCmdArgs) -> Result<ResolvedBatchInput, String> {
    let reads_stdin_for_boot = args.boot_json.is_none() || args.boot_json.as_deref() == Some("-");
    if reads_stdin_for_boot && args.brief.as_deref() == Some("-") {
        return Err(
            "invalid_input: cannot read both --boot-json and --brief from stdin".to_owned(),
        );
    }

    let raw_json = match args.boot_json.as_deref() {
        None | Some("-") => {
            read_text_arg_bounded(Some("-"), MAX_BOOT_JSON_BYTES, "batch-preflight input")?
        }
        Some(path_spec) => {
            let path = expand_tilde(path_spec);
            read_bounded_file(&path, MAX_BOOT_JSON_BYTES, "boot JSON")?
        }
    };

    let parsed = parse_json_no_duplicate_keys(&raw_json)
        .map_err(|err| format!("invalid_input: failed to parse batch-preflight JSON: {err}"))?;
    let Some(obj) = parsed.as_object() else {
        return Err("invalid_input: batch-preflight input JSON must be an object".to_owned());
    };

    if obj.contains_key("boot") {
        if obj.contains_key("v") {
            return Err(
                "invalid_input: batch-preflight payload cannot specify both 'boot' and 'v'"
                    .to_owned(),
            );
        }
        for key in obj.keys() {
            if !ALLOWED_COMBINED_KEYS.contains(&key.as_str()) {
                return Err(format!(
                    "invalid_input: unknown batch-preflight payload key {key:?}"
                ));
            }
        }
        let boot = obj
            .get("boot")
            .cloned()
            .ok_or_else(|| "invalid_input: combined payload missing 'boot' field".to_owned())?;
        if !boot.is_object() {
            return Err(
                "invalid_input: combined payload 'boot' field must be a JSON object".to_owned(),
            );
        }
        let json_brief = parse_optional_json_str(obj, "brief")?;
        let brief = match args.brief.as_deref() {
            Some(spec) => read_text_arg_bounded(Some(spec), MAX_ROUTE_BRIEF_BYTES, "brief")?,
            None => json_brief.ok_or_else(|| {
                "invalid_input: combined payload missing string 'brief' field".to_owned()
            })?,
        };
        let json_role = parse_optional_json_str(obj, "role")?;
        let json_tier = parse_optional_json_str(obj, "tier")?;
        let json_context = parse_optional_json_str(obj, "context")?;
        let mut paths = parse_json_paths(obj.get("paths"))?;
        paths.extend(args.paths.iter().cloned());
        return Ok(ResolvedBatchInput {
            boot,
            brief,
            role: args.role.clone().or(json_role),
            tier: args.tier.clone().or(json_tier),
            paths,
            context: args.context.clone().or(json_context),
        });
    }

    for key in [
        "paths",
        "roles",
        "playbooks_dir",
        "manifest",
        "role",
        "tier",
        "context",
        "brief",
    ] {
        if obj.contains_key(key) {
            return Err(format!(
                "invalid_input: raw boot JSON cannot contain combined-payload key {key:?} without 'boot'"
            ));
        }
    }

    let Some(brief_spec) = args.brief.as_deref() else {
        return Err(
            "invalid_input: batch-preflight requires --brief when passing raw Engram v1 boot JSON"
                .to_owned(),
        );
    };
    let brief = read_text_arg_bounded(Some(brief_spec), MAX_ROUTE_BRIEF_BYTES, "brief")?;
    Ok(ResolvedBatchInput {
        boot: parsed,
        brief,
        role: args.role.clone(),
        tier: args.tier.clone(),
        paths: args.paths.clone(),
        context: args.context.clone(),
    })
}

fn parse_optional_json_str(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(raw) = val.as_str() else {
        return Err(format!(
            "invalid_input: combined payload '{key}' field must be a string"
        ));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

fn parse_json_paths(val: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(raw) = val else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = raw.as_array() else {
        return Err(
            "invalid_input: combined payload 'paths' field must be an array of strings".to_owned(),
        );
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(
                "invalid_input: combined payload 'paths' entries must be strings".to_owned(),
            );
        };
        if !s.trim().is_empty() {
            out.push(s.to_owned());
        }
    }
    Ok(out)
}

fn parse_json_no_duplicate_keys(raw: &str) -> Result<Value, String> {
    serde_json::from_str::<StrictValue>(raw)
        .map(|v| v.0)
        .map_err(|err| err.to_string())
}

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictValueVisitor).map(Self)
    }
}

struct StrictValueVisitor;

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element::<StrictValue>()? {
            out.push(elem.0);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some((key, val)) = access.next_entry::<String, StrictValue>()? {
            if map.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key {key:?}"
                )));
            }
            map.insert(key, val.0);
        }
        Ok(Value::Object(map))
    }
}
