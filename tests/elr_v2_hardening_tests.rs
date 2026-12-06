#![forbid(unsafe_code)]
//! Adversarial & hardening regression tests closing Terra R1 findings P1-1..P1-8 & P2-9..P2-12.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

use engram_reflex::{
    Client, Config, DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DECIDE_BASE_URL_ENV,
    DECIDE_CUSTOM_API_KEY_ENV, DECIDE_OFFLINE_ENV, DEFAULT_EXTRACT_FALLBACK_MODEL,
    DEFAULT_RERANK_FALLBACK_MODEL, DEFAULT_RERANK_MODEL, DEFAULT_ROUTE_MODEL, DecisionRequest,
    ExtractBackend, ExtractOptions, ExtractSchema, ExtractedData, MAX_EXTRACT_RAW_BYTES,
    MAX_ROUTE_BRIEF_BYTES, Provider, Question, RerankResult, RolesCatalog, RouteBackend,
    RouteOptions, SecretString, SentinelCheck, Tier, WorkflowOptions, builtin_playbooks,
    check_no_egress_sentinel, extract, extract_failure_v1_offline, extract_pr_v1_offline,
    load_roles_catalog, parse_strict_data, rerank_engram, route_atom, route_with_catalogs,
    validate_base_url, validate_base_url_with_policy,
};

struct ZeroSocketProbe {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ZeroSocketProbe {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let s = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while s.load(Ordering::Relaxed) == 0 {
                if listener.accept().is_ok() {
                    h.fetch_add(1, Ordering::SeqCst);
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        Self {
            addr,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for ZeroSocketProbe {
    fn drop(&mut self) {
        self.stop.store(1, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct MockReply {
    status: u16,
    body: String,
    delay: Duration,
}

impl MockReply {
    fn json(status: u16, val: Value) -> Self {
        Self {
            status,
            body: val.to_string(),
            delay: Duration::ZERO,
        }
    }

    fn delayed(status: u16, val: Value, delay: Duration) -> Self {
        Self {
            status,
            body: val.to_string(),
            delay,
        }
    }
}

struct MockServer {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<(String, String)>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start<F>(expected: usize, handler: F) -> Self
    where
        F: Fn(usize, &str, &str) -> MockReply + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let cap = Arc::clone(&captured);
        let handle = thread::spawn(move || {
            for idx in 0..expected {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let (path, body) = read_http_req(&mut stream);
                cap.lock().expect("lock").push((path.clone(), body.clone()));
                let reply = handler(idx, &path, &body);
                if !reply.delay.is_zero() {
                    thread::sleep(reply.delay);
                }
                let raw = format!(
                    "HTTP/1.1 {} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reply.body.len(),
                    reply.body
                );
                let _ = stream.write_all(raw.as_bytes());
                let _ = stream.flush();
            }
        });
        Self {
            addr,
            captured,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn captured(&self) -> Vec<(String, String)> {
        self.captured.lock().expect("lock").clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(handle) = self.handle.take()
        {
            let _ = handle.join();
        }
    }
}

fn read_http_req(stream: &mut std::net::TcpStream) -> (String, String) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    for line in String::from_utf8_lossy(&buf[..pos]).lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && buf.len() >= end + content_len
                {
                    break;
                }
            }
        }
    }
    let end = header_end.unwrap_or(buf.len());
    let path = String::from_utf8_lossy(&buf[..end])
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned();
    let body = String::from_utf8_lossy(&buf[end..buf.len().min(end + content_len)]).into_owned();
    (path, body)
}

fn sample_roles() -> RolesCatalog {
    serde_json::from_value(json!({
        "roles": {
            "scout": { "edits": false, "pool": [{ "effort": "medium" }], "efforts": ["medium", "high"] },
            "researcher": { "edits": false, "pool": [{ "effort": "low" }], "efforts": ["low", "medium"] },
            "architect": { "edits": true, "pool": [{ "effort": "high" }], "efforts": ["medium", "high"] },
            "reviewer": {
                "edits": false,
                "pool": [
                    { "effort": "medium" },
                    { "effort": "high", "when": "cross" },
                    { "effort": "xhigh", "when": "plan" }
                ],
                "efforts": ["medium", "high", "xhigh"]
            }
        },
        "aliases": { "reviewer-cross": "reviewer" }
    }))
    .expect("roles")
}

// ---------- P1-1: Sentinel coverage on ALL input paths, nonexistent targets, symlinks ----------

#[test]
fn p1_1_sentinel_blocks_egress_across_all_input_paths_nonexistent_targets_and_symlinks() {
    let probe = ZeroSocketProbe::start();
    let root = TempDir::new().expect("tempdir");
    let unprotected = root.path().join("open-repo");
    let protected = root.path().join("secret-repo");
    std::fs::create_dir_all(unprotected.join(".git")).expect("open .git");
    std::fs::create_dir_all(protected.join(".git")).expect("prot .git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");

    let brief_file = protected.join("brief.txt");
    std::fs::write(&brief_file, "Refactor internal helper").expect("brief");
    let boot_file = protected.join("boot.json");
    std::fs::write(
        &boot_file,
        json!({"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"secret","heat":500}]}}).to_string(),
    )
    .expect("boot");
    let roles_file = unprotected.join("roles.json");
    std::fs::write(&roles_file, serde_json::to_string(&sample_roles()).unwrap()).expect("roles");
    let bin = env!("CARGO_BIN_EXE_decide");

    // 1. `route --brief @<protected>/brief.txt` from unprotected CWD
    let out1 = Command::new(bin)
        .current_dir(&unprotected)
        .env(DECIDE_BASE_URL_ENV, probe.url("/api/alpha/decisions"))
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env(DECIDE_CUSTOM_API_KEY_ENV, "gw-key-123456")
        .env_remove(DECIDE_OFFLINE_ENV)
        .args([
            "route",
            "--brief",
            &format!("@{}", brief_file.display()),
            "--roles",
            roles_file.to_str().unwrap(),
        ])
        .output()
        .expect("route @protected");
    assert!(out1.status.success());
    let j1: Value = serde_json::from_slice(&out1.stdout).expect("json");
    assert_eq!(j1["offline"], true);

    // 2. `rerank-engram --boot-json <protected>/boot.json` from unprotected CWD
    let out2 = Command::new(bin)
        .current_dir(&unprotected)
        .env(DECIDE_BASE_URL_ENV, probe.url("/api/alpha/decisions"))
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env(DECIDE_CUSTOM_API_KEY_ENV, "gw-key-123456")
        .env_remove(DECIDE_OFFLINE_ENV)
        .args([
            "rerank-engram",
            "--boot-json",
            boot_file.to_str().unwrap(),
            "--task",
            "Check task",
        ])
        .output()
        .expect("rerank protected boot");
    assert!(out2.status.success());
    let j2: Value = serde_json::from_slice(&out2.stdout).expect("json");
    assert_eq!(j2["stats"]["offline"], true);

    // 3. `route --path <protected>/crates/future/nonexistent.rs`
    let nonexistent = protected.join("crates/future/nonexistent.rs");
    assert!(matches!(
        check_no_egress_sentinel(&nonexistent),
        SentinelCheck::Found(_)
    ));
    let out3 = Command::new(bin)
        .current_dir(&unprotected)
        .env(DECIDE_BASE_URL_ENV, probe.url("/api/alpha/decisions"))
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env(DECIDE_CUSTOM_API_KEY_ENV, "gw-key-123456")
        .env_remove(DECIDE_OFFLINE_ENV)
        .args([
            "route",
            "--brief",
            "Add new file",
            "--path",
            nonexistent.to_str().unwrap(),
            "--roles",
            roles_file.to_str().unwrap(),
        ])
        .output()
        .expect("route nonexistent target");
    assert!(out3.status.success());
    let j3: Value = serde_json::from_slice(&out3.stdout).expect("json");
    assert_eq!(j3["offline"], true);

    assert_eq!(
        probe.hits(),
        0,
        "zero sockets must be dialed across all sentinel cases"
    );
}

#[cfg(unix)]
#[test]
fn p1_1_symlinks_into_and_out_of_protected_repo_trigger_sentinel() {
    use std::os::unix::fs::symlink;
    let root = TempDir::new().expect("tempdir");
    let unprotected = root.path().join("open-repo");
    let protected = root.path().join("secret-repo");
    std::fs::create_dir_all(unprotected.join(".git")).expect("open .git");
    std::fs::create_dir_all(protected.join(".git")).expect("prot .git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");

    let brief_file = protected.join("brief.txt");
    std::fs::write(&brief_file, "secret").expect("brief");
    let link_into_prot = unprotected.join("link_brief.txt");
    symlink(&brief_file, &link_into_prot).expect("symlink in");
    assert!(matches!(
        check_no_egress_sentinel(&link_into_prot),
        SentinelCheck::Found(_)
    ));

    let open_file = unprotected.join("open.txt");
    std::fs::write(&open_file, "hi").expect("open file");
    let link_out_of_prot = protected.join("link_open.txt");
    symlink(&open_file, &link_out_of_prot).expect("symlink out");
    assert!(matches!(
        check_no_egress_sentinel(&link_out_of_prot),
        SentinelCheck::Found(_)
    ));
}

#[cfg(unix)]
#[test]
fn p1_1_indeterminate_permission_error_fails_closed() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = TempDir::new().expect("tempdir");
    let engram_dir = tmp.path().join(".engram");
    std::fs::create_dir_all(&engram_dir).expect("mkdir .engram");
    std::fs::set_permissions(&engram_dir, std::fs::Permissions::from_mode(0o000)).expect("chmod 0");
    let check = check_no_egress_sentinel(tmp.path());
    std::fs::set_permissions(&engram_dir, std::fs::Permissions::from_mode(0o755)).expect("restore");
    // When running as non-root, stat inside mode-000 dir returns EACCES -> Indeterminate (fail-closed).
    if std::env::var("USER").as_deref() != Ok("root") {
        assert!(
            matches!(check, SentinelCheck::Indeterminate { .. }),
            "expected Indeterminate on EACCES, got {check:?}"
        );
    }
}

// ---------- P1-2: Structural DECIDE_BASE_URL host & scheme policy ----------

#[test]
fn p1_2_base_url_host_scheme_and_custom_credential_policy() {
    assert!(validate_base_url("https://openrouter.ai/api/alpha/decisions").is_ok());
    assert!(validate_base_url("https://api.openrouter.ai/api/alpha/decisions").is_ok());
    assert!(validate_base_url("https://evil.example/api/alpha/decisions").is_err());
    assert!(validate_base_url("http://evil.example/api/alpha/decisions").is_err());
    assert!(validate_base_url("http://127.0.0.1:8080/api/alpha/decisions").is_err());
    assert!(validate_base_url("https://user:pass@openrouter.ai/api/alpha/decisions").is_err());

    // Custom opt-in allows custom https:// and loopback http://, never remote plaintext http://.
    assert!(validate_base_url_with_policy("https://gw.corp.example/v1", true).is_ok());
    assert!(validate_base_url_with_policy("http://127.0.0.1:8080/v1", true).is_ok());
    assert!(validate_base_url_with_policy("http://localhost:8080/v1", true).is_ok());
    assert!(validate_base_url_with_policy("http://[::1]:8080/v1", true).is_ok());
    assert!(validate_base_url_with_policy("http://evil.example/v1", true).is_err());

    // Custom gateway must NOT forward OPENROUTER_API_KEY when DECIDE_CUSTOM_API_KEY is unset.
    let probe = ZeroSocketProbe::start();
    let bin = env!("CARGO_BIN_EXE_decide");
    let tmp = TempDir::new().expect("tempdir");
    std::fs::create_dir_all(tmp.path().join(".git")).expect("git");
    let out = Command::new(bin)
        .current_dir(tmp.path())
        .env(DECIDE_BASE_URL_ENV, probe.url("/api/alpha/decisions"))
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env("OPENROUTER_API_KEY", "sk-or-must-not-leak-123456")
        .env_remove(DECIDE_CUSTOM_API_KEY_ENV)
        .env_remove(DECIDE_OFFLINE_ENV)
        .args(["ask", "--input", "hello", "--noul", "ok=Is ok?"])
        .output()
        .expect("ask custom gw");
    assert!(!out.status.success());
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert!(
        parsed["error"]
            .as_str()
            .unwrap_or("")
            .contains("DECIDE_CUSTOM_API_KEY")
    );
    assert_eq!(probe.hits(), 0);
}

// ---------- P1-3: Redact API key echoed in upstream HTTP error bodies ----------

#[test]
fn p1_3_extract_redacts_api_key_echoed_in_direct_and_failover_http_errors() {
    let secret = "or-super-secret-token-987654";

    // 1. Direct 401 echoing the exact secret
    let s1 = MockServer::start(1, move |_idx, _path, _body| {
        MockReply::json(
            401,
            json!({"error": {"message": format!("bad Bearer {secret}")}}),
        )
    });
    let c1 = Client::new(Config::default())
        .expect("c1")
        .with_endpoints(s1.url("/api/alpha/decisions"), s1.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(secret));
    let r1 = extract(
        &c1,
        ExtractSchema::FailureV1,
        "test result: ok. 1 passed; 0 failed;",
        &ExtractOptions::default(),
    )
    .expect("fallback on 401");
    let e1 = r1.error.as_deref().unwrap_or("");
    assert!(!e1.contains(secret), "secret leaked in direct error: {e1}");
    assert!(e1.contains("[REDACTED]"));

    // 2. Failover 429 echoing secret on attempt 1, 200 on attempt 2
    let s2 = MockServer::start(2, move |idx, _path, _body| {
        if idx == 0 {
            MockReply::json(
                429,
                json!({"error": {"message": format!("rate limit for key {secret}")}}),
            )
        } else {
            MockReply::json(
                200,
                json!({
                    "model": DEFAULT_EXTRACT_FALLBACK_MODEL,
                    "choices": [{"message": {"content": "{\"error_code\":null,\"primary_file\":null,\"line_number\":null,\"failing_test\":null}"}}]
                }),
            )
        }
    });
    let c2 = Client::new(Config::default())
        .expect("c2")
        .with_endpoints(s2.url("/api/alpha/decisions"), s2.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(secret));
    let r2 = extract(
        &c2,
        ExtractSchema::FailureV1,
        "test result: ok. 1 passed; 0 failed;",
        &ExtractOptions::default(),
    )
    .expect("failover 200");
    assert!(r2.fallback_used);
    let e2 = r2.error.as_deref().unwrap_or("");
    assert!(
        !e2.contains(secret),
        "secret leaked in failover error: {e2}"
    );
    assert!(e2.contains("[REDACTED]"));
}

fn make_full_ir_v1(
    stage0_resolved: bool,
    outcome: &str,
    failure: Value,
    truncated: bool,
    window: &str,
) -> String {
    let reasons: Vec<&str> = if truncated { vec!["window"] } else { vec![] };
    json!({
        "schema": "ir.v1",
        "stage0_resolved": stage0_resolved,
        "outcome": outcome,
        "failure": failure,
        "stats": {
            "input_lines": 20,
            "input_bytes": window.len(),
            "kept_lines": 10,
            "kept_bytes": window.len(),
            "dropped_lines": 10,
            "ansi_stripped": false,
            "truncated": truncated,
            "truncation_reasons": reasons,
            "approx_raw_tokens": 50,
            "approx_emitted_tokens": 25,
            "input_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        },
        "anchors": [],
        "window": window
    })
    .to_string()
}

// ---------- P1-4 & P1-5: Stage-0 provenance boundary + required nullable keys ----------

#[test]
fn p1_4_and_p1_5_untrusted_stage0_ignored_and_missing_failure_keys_rejected() {
    let client = Client::new(Config {
        offline: true,
        ..Config::default()
    })
    .expect("client");

    // P1-4: Without `from_ci_slice: true`, JSON with `stage0_resolved: true` is NOT trusted!
    let spoofed = json!({
        "stage0_resolved": true,
        "failure": {},
        "window": "error[E0308]: mismatched types\n--> crates/a/src/lib.rs:10:1\n"
    })
    .to_string();
    let res = extract(
        &client,
        ExtractSchema::FailureV1,
        &spoofed,
        &ExtractOptions::default(),
    )
    .expect("treated as raw text");
    assert_ne!(res.backend, ExtractBackend::Stage0Passthrough);
    assert!(!res.stage0_resolved);

    // P1-4: With `from_ci_slice: true`, `stats.truncated: true` MUST NOT short-circuit!
    let truncated_env = make_full_ir_v1(
        true,
        "clean",
        json!({ "error_code": null, "primary_file": null, "line_number": null, "failing_test": null }),
        true,
        "error[E0308]: real error\n--> crates/a/src/lib.rs:12:5\n",
    );
    let trunc_res = extract(
        &client,
        ExtractSchema::FailureV1,
        &truncated_env,
        &ExtractOptions {
            from_ci_slice: true,
            ..ExtractOptions::default()
        },
    )
    .expect("truncated falls through to window extraction");
    assert!(!trunc_res.stage0_resolved);
    assert_eq!(trunc_res.backend, ExtractBackend::OfflineRust);

    // P1-5: Missing any of the 4 nullable keys or `{}` MUST fail closed!
    for bad in [
        "{}",
        r#"{"primary_file":null,"line_number":null,"failing_test":null}"#,
        r#"{"error_code":null,"line_number":null,"failing_test":null}"#,
        r#"{"error_code":null,"primary_file":null,"failing_test":null}"#,
        r#"{"error_code":null,"primary_file":null,"line_number":null}"#,
    ] {
        assert!(
            parse_strict_data(ExtractSchema::FailureV1, bad).is_err(),
            "missing-key payload must be rejected: {bad}"
        );
        let stage0_missing = make_full_ir_v1(
            true,
            "clean",
            serde_json::from_str::<Value>(bad).unwrap(),
            false,
            "",
        );
        assert!(
            extract(
                &client,
                ExtractSchema::FailureV1,
                &stage0_missing,
                &ExtractOptions {
                    from_ci_slice: true,
                    ..ExtractOptions::default()
                }
            )
            .is_err(),
            "stage0 missing-key payload must be rejected: {bad}"
        );
    }
}

// ---------- P1-6: Fail-closed roles.json validation & conditional `when` ----------

#[test]
fn p1_6_roles_validation_absent_floor_and_conditional_when_handling() {
    let tmp = TempDir::new().expect("tempdir");
    // Missing explicit roles file -> Err
    assert!(load_roles_catalog(Some(Path::new("/nonexistent/roles.json"))).is_err());

    // Empty `{}` -> Err
    let empty_roles = tmp.path().join("empty.json");
    std::fs::write(&empty_roles, "{}").expect("write");
    assert!(load_roles_catalog(Some(&empty_roles)).is_err());

    // Invalid effort -> Err
    let bad_effort = tmp.path().join("bad_effort.json");
    std::fs::write(
        &bad_effort,
        r#"{"roles":{"scout":{"pool":[{"effort":"turbo"}]}}}"#,
    )
    .expect("write");
    assert!(load_roles_catalog(Some(&bad_effort)).is_err());

    // Dangling alias -> Err
    let bad_alias = tmp.path().join("bad_alias.json");
    std::fs::write(
        &bad_alias,
        r#"{"roles":{"scout":{"pool":[{"effort":"medium"}]}},"aliases":{"ghost":"missing"}}"#,
    )
    .expect("write");
    assert!(load_roles_catalog(Some(&bad_alias)).is_err());

    let offline = Client::new(Config {
        offline: true,
        ..Config::default()
    })
    .expect("offline");

    // Unknown role -> fail closed (`Err`)
    assert!(
        route_with_catalogs(
            &offline,
            "Simple task",
            &builtin_playbooks(),
            &sample_roles(),
            &RouteOptions {
                role: Some("nonexistent-role".to_owned()),
                ..RouteOptions::default()
            },
            Instant::now(),
        )
        .is_err()
    );

    // Absent default roles catalog -> conservative fail-closed `Tier::High` floor!
    let absent_res = route_with_catalogs(
        &offline,
        "Fix typo in README.md",
        &builtin_playbooks(),
        &RolesCatalog::absent(),
        &RouteOptions {
            requested_tier: Some(Tier::Low),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("absent catalog clamps conservatively");
    assert_eq!(absent_res.recommended_tier, Tier::High);
    assert!(absent_res.floor_applied);

    // Conditional `when: "plan"` on `reviewer` -> XHigh!
    let plan_res = route_with_catalogs(
        &offline,
        "Perform pre-build plan check on architecture",
        &builtin_playbooks(),
        &sample_roles(),
        &RouteOptions {
            role: Some("reviewer".to_owned()),
            context: Some("plan".to_owned()),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("conditional plan");
    assert_eq!(plan_res.recommended_tier, Tier::XHigh);
    assert!(plan_res.floor_applied);
}

// ---------- P1-7: Complete Decisions batch validation & finite ranges ----------

#[test]
fn p1_7_missing_or_out_of_range_safety_answer_raises_conservative_high_floor() {
    let playbooks = builtin_playbooks();
    let pb_count = playbooks.len();
    // Server omits `requires_winvm` completely!
    let server = MockServer::start(1, move |_idx, _path, _body| {
        let mut answers = serde_json::Map::new();
        for i in 0..pb_count {
            answers.insert(
                format!("pb_{i}"),
                json!({ "type": "score", "score": 0.1, "confidence": 0.9 }),
            );
        }
        answers.insert(
            "elevated_safety_risk".to_owned(),
            json!({ "type": "noul", "noul": 0.05, "confidence": 0.95 }),
        );
        // `requires_winvm` intentionally omitted!
        MockReply::json(
            200,
            json!({ "model": DEFAULT_ROUTE_MODEL, "answers": answers }),
        )
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );

    let res = route_with_catalogs(
        &client,
        "Rename internal helper",
        &playbooks,
        &sample_roles(),
        &RouteOptions {
            role: Some("researcher".to_owned()),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("falls back conservatively");
    assert_eq!(res.backend, RouteBackend::OfflineRust);
    assert!(res.fallback_used);
    assert!(res.risk_flags.contains(&"safety_unverified".to_owned()));
    assert_eq!(res.recommended_tier, Tier::High);
    assert!(res.floor_applied);
}

// ---------- P1-8: Offline extraction anti-false-clean & conservative booleans ----------

#[test]
fn p1_8_offline_extraction_rejects_unresolved_failure_and_handles_adversarial_pr() {
    // Unparseable failure evidence MUST NOT return all-null "clean" FailureV1!
    assert!(
        extract_failure_v1_offline("error: linker `cc` not found\nerror: linker failed\n").is_err()
    );

    // Adversarial `pr.v1`: `src/windows/mod.rs` + `unsafe { /* no unsafe */ }` + removed pub fn with misleading comment
    let adversarial_pr = "\
diff --git a/src/windows/mod.rs b/src/windows/mod.rs\n\
+unsafe { /* no unsafe */ raw_call(); }\n\
-pub fn legacy_open() -> i32 {\n\
+// no breaking change\n";
    let pr = extract_pr_v1_offline(adversarial_pr).expect("pr parse");
    assert!(pr.uses_unsafe_ffi, "comment must not suppress unsafe token");
    assert!(
        pr.requires_windows_test,
        "src/windows/ must require windows test"
    );
    assert!(
        pr.breaking_api_change,
        "removed pub fn must flag breaking change"
    );
}

// ---------- P2-9, P2-10, P2-11, P2-12 ----------

#[test]
fn p2_9_streaming_input_caps_reject_oversized_extract_and_route() {
    let client = Client::new(Config {
        offline: true,
        ..Config::default()
    })
    .expect("client");

    let oversized_extract = "x".repeat(MAX_EXTRACT_RAW_BYTES + 1);
    assert!(
        extract(
            &client,
            ExtractSchema::FailureV1,
            &oversized_extract,
            &ExtractOptions::default()
        )
        .is_err()
    );

    let oversized_brief = "y".repeat(MAX_ROUTE_BRIEF_BYTES + 1);
    assert!(
        route_with_catalogs(
            &client,
            &oversized_brief,
            &builtin_playbooks(),
            &sample_roles(),
            &RouteOptions::default(),
            Instant::now(),
        )
        .is_err()
    );

    // CLI stdin streaming cap test
    let bin = env!("CARGO_BIN_EXE_decide");
    let mut child = Command::new(bin)
        .args(["--offline", "route"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(oversized_brief.as_bytes());
    let out = child.wait_with_output().expect("wait");
    assert!(!out.status.success());
}

#[test]
fn p2_10_shared_wall_clock_deadline_skips_failover_when_budget_exhausted() {
    let server = MockServer::start(1, |_idx, _path, _body| {
        MockReply::delayed(
            503,
            json!({"error": {"message": "slow 503"}}),
            Duration::from_millis(160),
        )
    });
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );

    let started = Instant::now();
    let res = extract(
        &client,
        ExtractSchema::FailureV1,
        "test result: ok. 1 passed; 0 failed;",
        &ExtractOptions {
            timeout_ms: Some(100),
            ..ExtractOptions::default()
        },
    )
    .expect("falls back locally after deadline");
    assert!(started.elapsed() < Duration::from_millis(260));
    assert_eq!(
        server.captured().len(),
        1,
        "must skip failover once deadline is exhausted"
    );
    assert_eq!(res.backend, ExtractBackend::OfflineRust);
    assert!(res.fallback_used);
}

#[test]
fn p2_11_typed_505_failover_and_rerank_reports_fallback_used_true() {
    let server = MockServer::start(2, |idx, _path, body| {
        let req: Value = serde_json::from_str(body).expect("json");
        if idx == 0 {
            assert_eq!(req["model"], DEFAULT_RERANK_MODEL);
            MockReply::json(
                505,
                json!({"error": {"message": "http version unsupported"}}),
            )
        } else {
            assert_eq!(req["model"], DEFAULT_RERANK_FALLBACK_MODEL);
            MockReply::json(
                200,
                json!({
                    "model": DEFAULT_RERANK_FALLBACK_MODEL,
                    "answers": { "m_0": { "type": "score", "score": 2.5, "confidence": 0.9 } }
                }),
            )
        }
    });
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );

    let boot = json!({"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"WAL","heat":500}]}});
    let res =
        rerank_engram(&client, &boot, "WAL", 5, 1.0, &WorkflowOptions::default()).expect("rerank");
    let RerankResult::Filtered { ok, stats, .. } = res else {
        panic!("expected filtered");
    };
    assert!(ok);
    assert!(
        stats.fallback_used,
        "must report fallback_used=true on failover"
    );
    assert_eq!(stats.model.as_deref(), Some(DEFAULT_RERANK_FALLBACK_MODEL));
    assert_eq!(server.captured().len(), 2);
}

#[test]
fn p2_12_route_pins_openrouter_even_when_config_defaults_to_gemini() {
    let playbooks = builtin_playbooks();
    let pb_count = playbooks.len();
    let gemini_probe = ZeroSocketProbe::start();
    let openrouter_server = MockServer::start(1, move |_idx, path, body| {
        assert_eq!(path, "/api/alpha/decisions");
        let req: Value = serde_json::from_str(body).expect("json");
        assert_eq!(req["model"], DEFAULT_ROUTE_MODEL);
        let mut answers = serde_json::Map::new();
        for i in 0..pb_count {
            answers.insert(
                format!("pb_{i}"),
                json!({ "type": "score", "score": 0.1, "confidence": 0.9 }),
            );
        }
        answers.insert(
            "elevated_safety_risk".to_owned(),
            json!({ "type": "noul", "noul": 0.05, "confidence": 0.95 }),
        );
        answers.insert(
            "requires_winvm".to_owned(),
            json!({ "type": "noul", "noul": 0.05, "confidence": 0.95 }),
        );
        MockReply::json(
            200,
            json!({ "model": DEFAULT_ROUTE_MODEL, "answers": answers }),
        )
    });

    let cfg = Config {
        default_text_provider: Provider::Gemini,
        ..Config::default()
    };
    let client = Client::new(cfg)
        .expect("client")
        .with_endpoints(
            openrouter_server.url("/api/alpha/decisions"),
            gemini_probe.url("/gemini"),
        )
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        )
        .with_api_key(Provider::Gemini, SecretString::new("gem-test-key-abcdef"));

    let res = route_with_catalogs(
        &client,
        "Small docs tweak",
        &playbooks,
        &sample_roles(),
        &RouteOptions {
            role: Some("scout".to_owned()),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("route");
    assert_eq!(res.backend, RouteBackend::OpenrouterDecisions);
    assert_eq!(openrouter_server.captured().len(), 1);
    assert_eq!(
        gemini_probe.hits(),
        0,
        "route must never touch Gemini endpoint"
    );
    let _ = ExtractedData::Failure(Default::default());
}

// ---------- Terra R2 P1-1..P1-7 & P2-1 Regression Tests ----------

#[cfg(unix)]
#[test]
fn r2_p1_1_symlink_before_dotdot_resolves_through_protected_repo() {
    use std::os::unix::fs::symlink;
    let root = TempDir::new().expect("tempdir");
    let outside = root.path().join("outside");
    let protected = root.path().join("protected");
    let protected_sub = protected.join("subdir");
    std::fs::create_dir_all(outside.join(".git")).expect("outside git");
    std::fs::create_dir_all(protected.join(".git")).expect("prot git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(&protected_sub).expect("subdir");
    std::fs::write(protected.join("secret.txt"), "top-secret").expect("secret");

    // `/outside/link` -> `/protected/subdir`, so `/outside/link/../secret.txt` resolves
    // to `/protected/secret.txt` on the OS (must NOT collapse `..` lexically first!).
    let link = outside.join("link");
    symlink(&protected_sub, &link).expect("symlink");
    let tricky = link.join("..").join("secret.txt");
    assert!(
        matches!(check_no_egress_sentinel(&tricky), SentinelCheck::Found(_)),
        "symlink-before-.. must detect protected sentinel: {}",
        tricky.display()
    );
}

#[test]
fn r2_p1_1_library_client_enforces_env_and_sentinel_even_after_with_offline_false() {
    let root = TempDir::new().expect("tempdir");
    let protected = root.path().join("prot");
    std::fs::create_dir_all(protected.join(".git")).expect("git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");

    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(false);

    // DECIDE_OFFLINE=1 cannot be bypassed by `with_offline(false)`
    let env_reason = client.effective_offline_reason_with(
        |name| (name == DECIDE_OFFLINE_ENV).then(|| "1".to_owned()),
        Some(root.path()),
    );
    assert!(env_reason.is_some());

    // CWD `.engram/no-egress` sentinel cannot be bypassed by `with_offline(false)`
    let cwd_reason = client.effective_offline_reason_with(|_| None, Some(&protected));
    assert!(cwd_reason.is_some());

    // Direct library `decide()` with media path inside protected repo dials ZERO sockets.
    let probe = ZeroSocketProbe::start();
    let img = protected.join("shot.png");
    std::fs::write(&img, [0x89, b'P', b'N', b'G']).expect("png");
    let live_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(Provider::Gemini, SecretString::new("gem-key-123456"));
    let mut questions = std::collections::BTreeMap::new();
    questions.insert("ok".to_owned(), Question::noul("Is ok?"));
    let resp = live_client.decide(&DecisionRequest {
        text: "check".to_owned(),
        media_paths: vec![img],
        questions,
        ..DecisionRequest::default()
    });
    assert!(resp.offline);
    assert_eq!(probe.hits(), 0);
}

#[test]
fn r2_p1_2_http_redirects_disabled_for_openrouter_and_gemini() {
    let target_probe = ZeroSocketProbe::start();
    let target_url = target_probe.url("/steal");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind redirector");
    let addr = listener.local_addr().expect("addr");
    let redirect_handle = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = read_http_req(&mut stream);
            let raw = format!(
                "HTTP/1.1 302 Found\r\nLocation: {target_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(raw.as_bytes());
            let _ = stream.flush();
        }
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            format!("http://{addr}/api/alpha/decisions"),
            format!("http://{addr}/gemini"),
        )
        .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"))
        .with_api_key(Provider::Gemini, SecretString::new("gem-key-123456"));

    let mut questions = std::collections::BTreeMap::new();
    questions.insert("ok".to_owned(), Question::noul("Ok?"));
    let or_resp = client.decide(&DecisionRequest {
        text: "hello".to_owned(),
        questions: questions.clone(),
        provider: Some(Provider::OpenRouter),
        ..DecisionRequest::default()
    });
    assert!(!or_resp.ok);
    assert!(or_resp.error.as_deref().unwrap_or("").contains("HTTP 302"));

    let gem_resp = client.decide(&DecisionRequest {
        text: "hello".to_owned(),
        questions,
        provider: Some(Provider::Gemini),
        ..DecisionRequest::default()
    });
    assert!(!gem_resp.ok);
    assert!(gem_resp.error.as_deref().unwrap_or("").contains("HTTP 302"));

    let _ = redirect_handle.join();
    assert_eq!(
        target_probe.hits(),
        0,
        "redirects must NEVER be followed to another host/scheme"
    );
}

#[test]
fn r2_p1_3_json_escaped_api_key_in_chat_error_is_redacted_direct_and_failover() {
    let secret = "or-secret-key-987654";
    // JSON-escape the 's' (\u0073) so raw bytes do NOT contain the literal substring!
    let escaped_body_401 = r#"{"error":{"message":"invalid bearer or-\u0073ecret-key-987654"}}"#;
    let escaped_body_429 = r#"{"error":{"message":"429 for or-\u0073ecret-key-987654"}}"#;

    let s1 = MockServer::start(1, move |_idx, _path, _body| MockReply {
        status: 401,
        body: escaped_body_401.to_owned(),
        delay: Duration::ZERO,
    });
    let c1 = Client::new(Config::default())
        .expect("c1")
        .with_endpoints(s1.url("/api/alpha/decisions"), s1.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(secret));
    let r1 = extract(
        &c1,
        ExtractSchema::FailureV1,
        "test result: ok. 1 passed; 0 failed;",
        &ExtractOptions::default(),
    )
    .expect("fallback on 401");
    let e1 = r1.error.as_deref().unwrap_or("");
    assert!(!e1.contains(secret), "escaped secret leaked in 401: {e1}");
    assert!(e1.contains("[REDACTED]"));

    let s2 = MockServer::start(2, move |idx, _path, _body| {
        if idx == 0 {
            MockReply {
                status: 429,
                body: escaped_body_429.to_owned(),
                delay: Duration::ZERO,
            }
        } else {
            MockReply::json(
                200,
                json!({
                    "model": DEFAULT_EXTRACT_FALLBACK_MODEL,
                    "choices": [{"message": {"content": "{\"error_code\":null,\"primary_file\":null,\"line_number\":null,\"failing_test\":null}"}}]
                }),
            )
        }
    });
    let c2 = Client::new(Config::default())
        .expect("c2")
        .with_endpoints(s2.url("/api/alpha/decisions"), s2.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(secret));
    let r2 = extract(
        &c2,
        ExtractSchema::FailureV1,
        "test result: ok. 1 passed; 0 failed;",
        &ExtractOptions::default(),
    )
    .expect("failover 200");
    let e2 = r2.error.as_deref().unwrap_or("");
    assert!(!e2.contains(secret), "escaped secret leaked in 429: {e2}");
    assert!(e2.contains("[REDACTED]"));
}

#[test]
fn r2_p1_4_truncated_stage0_failure_cannot_become_clean_all_null() {
    let client = Client::new(Config {
        offline: true,
        ..Config::default()
    })
    .expect("client");

    // Envelope declares outcome="failure", truncated=true, but window only contains a passing line!
    let truncated_failure = make_full_ir_v1(
        true,
        "failure",
        json!({
            "error_code": "E0308",
            "primary_file": "src/lib.rs",
            "line_number": 10,
            "failing_test": null
        }),
        true,
        "test result: ok. 1 passed; 0 failed;\n",
    );
    let err = extract(
        &client,
        ExtractSchema::FailureV1,
        &truncated_failure,
        &ExtractOptions {
            from_ci_slice: true,
            ..ExtractOptions::default()
        },
    )
    .expect_err("truncated Stage-0 failure must NEVER return all-null clean");
    assert!(err.contains("outcome=\"failure\""));

    // Unresolved envelope with outcome="clean" and non-null failure is inconsistent -> Err
    let bad_clean = make_full_ir_v1(
        false,
        "clean",
        json!({
            "error_code": "E0308",
            "primary_file": null,
            "line_number": null,
            "failing_test": null
        }),
        false,
        "some text",
    );
    assert!(
        extract(
            &client,
            ExtractSchema::FailureV1,
            &bad_clean,
            &ExtractOptions {
                from_ci_slice: true,
                ..ExtractOptions::default()
            }
        )
        .is_err()
    );
}

#[test]
fn r2_p1_5_unknown_when_condition_fails_conservative_and_empty_when_rejected() {
    let bad_empty_when: RolesCatalog = serde_json::from_value(json!({
        "roles": {
            "reviewer": {
                "pool": [
                    { "effort": "medium" },
                    { "effort": "xhigh", "when": "   " }
                ]
            }
        }
    }))
    .expect("parse");
    assert!(bad_empty_when.validate().is_err());

    let unknown_when_roles: RolesCatalog = serde_json::from_value(json!({
        "roles": {
            "reviewer": {
                "pool": [
                    { "effort": "medium" },
                    { "effort": "xhigh", "when": "unrecognized_release_gate" }
                ],
                "efforts": ["medium", "high", "xhigh"]
            }
        }
    }))
    .expect("parse");
    let offline = Client::new(Config {
        offline: true,
        ..Config::default()
    })
    .expect("offline");

    let routed = route_with_catalogs(
        &offline,
        "Routine review",
        &builtin_playbooks(),
        &unknown_when_roles,
        &RouteOptions {
            role: Some("reviewer".to_owned()),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("conservative clamp");
    assert_eq!(routed.recommended_tier, Tier::XHigh);
    assert!(routed.floor_applied);
}

#[test]
fn r2_p1_6_wire_normalization_and_missing_answers_raise_conservative_high_floor() {
    let playbooks = builtin_playbooks();
    for bad_reply in [
        // Wrong-type `noul` string -> fails inside `parse_success`
        json!({
            "model": DEFAULT_ROUTE_MODEL,
            "answers": {
                "elevated_safety_risk": { "type": "noul", "noul": "not-a-number" }
            }
        }),
        // Missing `answers` object -> fails inside `parse_success`
        json!({ "model": DEFAULT_ROUTE_MODEL }),
    ] {
        let server = MockServer::start(1, move |_idx, _path, _body| {
            MockReply::json(200, bad_reply.clone())
        });
        let client = Client::new(Config::default())
            .expect("client")
            .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
            .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"));

        let res = route_with_catalogs(
            &client,
            "Rename internal variable",
            &playbooks,
            &sample_roles(),
            &RouteOptions {
                role: Some("researcher".to_owned()),
                ..RouteOptions::default()
            },
            Instant::now(),
        )
        .expect("conservative fallback");
        assert!(res.fallback_used);
        assert!(res.risk_flags.contains(&"safety_unverified".to_owned()));
        assert_eq!(res.recommended_tier, Tier::High);
        assert!(res.floor_applied);
    }
}

#[test]
fn r2_p1_7_and_p2_1_warning_independent_failure_string_aware_unsafe_and_expired_deadline() {
    // Warning block MUST NOT swallow a following `linker failed` line without a blank line!
    let warn_then_linker = "warning: unused variable: `x`\n  --> src/lib.rs:10:9\nlinker failed\n";
    assert!(
        extract_failure_v1_offline(warn_then_linker).is_err(),
        "warning block must not swallow following linker failure"
    );

    // `unsafe{ ... }` without space + `//` inside string literal + raw string with `/*`
    for snippet in [
        "+let p = unsafe{ core::ptr::null::<u8>() };\n",
        "+let url = \"http://example.com\"; unsafe { raw_call(); }\n",
        "+let s = r#\"/* not a comment */\"#; unsafe{ foo() }\n",
    ] {
        let pr = extract_pr_v1_offline(snippet).expect("pr parse");
        assert!(
            pr.uses_unsafe_ffi,
            "must detect unsafe in snippet: {snippet}"
        );
    }

    // P2-1: Already-expired shared deadline dials ZERO sockets!
    let probe = ZeroSocketProbe::start();
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"));
    let mut questions = std::collections::BTreeMap::new();
    questions.insert("q".to_owned(), Question::noul("Ok?"));
    let expired = Instant::now() - Duration::from_millis(1);
    let out = client.decide_with_failover_deadline(
        &DecisionRequest {
            text: "hi".to_owned(),
            questions,
            ..DecisionRequest::default()
        },
        DEFAULT_ROUTE_MODEL,
        DEFAULT_RERANK_MODEL,
        expired,
    );
    assert!(!out.response.ok);
    assert_eq!(probe.hits(), 0, "expired deadline must dial zero sockets");
}

// ---------- Terra R3 P1-1..P1-4 & P2-1 Regression Tests ----------

#[test]
fn r3_p1_1_library_route_enforces_sentinel_on_manifest_dir_roles_and_target_paths() {
    let probe = ZeroSocketProbe::start();
    let root = TempDir::new().expect("tempdir");
    let protected = root.path().join("protected-repo");
    let open_dir = root.path().join("open-repo");
    std::fs::create_dir_all(protected.join(".git")).expect("prot git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(open_dir.join(".git")).expect("open git");

    let prot_manifest = protected.join("route-manifest.json");
    std::fs::write(
        &prot_manifest,
        json!([{"id":"threat-model","description":"Security threat model","tags":["security"]}])
            .to_string(),
    )
    .expect("manifest");
    let prot_pb_dir = protected.join("playbooks");
    std::fs::create_dir_all(&prot_pb_dir).expect("pb dir");
    std::fs::write(prot_pb_dir.join("threat-model.md"), "# Threat model\n").expect("pb md");
    let prot_roles = protected.join("roles.json");
    std::fs::write(&prot_roles, serde_json::to_string(&sample_roles()).unwrap()).expect("roles");
    let open_roles = open_dir.join("roles.json");
    std::fs::write(&open_roles, serde_json::to_string(&sample_roles()).unwrap())
        .expect("open roles");

    let live_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"));

    // 1. Protected manifest_path
    let r1 = route_atom(
        &live_client,
        "Check security boundary",
        &RouteOptions {
            manifest_path: Some(prot_manifest),
            roles_path: Some(open_roles.clone()),
            ..RouteOptions::default()
        },
    )
    .expect("manifest offline");
    assert!(r1.offline);
    assert_eq!(r1.backend, RouteBackend::OfflineRust);

    // 2. Protected playbooks_dir
    let r2 = route_atom(
        &live_client,
        "Check security boundary",
        &RouteOptions {
            playbooks_dir: Some(prot_pb_dir),
            roles_path: Some(open_roles.clone()),
            ..RouteOptions::default()
        },
    )
    .expect("playbooks_dir offline");
    assert!(r2.offline);

    // 3. Protected roles_path
    let r3 = route_atom(
        &live_client,
        "Check security boundary",
        &RouteOptions {
            roles_path: Some(prot_roles),
            ..RouteOptions::default()
        },
    )
    .expect("roles offline");
    assert!(r3.offline);

    // 4. Protected target path in `route_with_catalogs` (even nonexistent file)
    let r4 = route_with_catalogs(
        &live_client,
        "Update internal module",
        &builtin_playbooks(),
        &sample_roles(),
        &RouteOptions {
            paths: vec![
                protected
                    .join("src/new_file.rs")
                    .to_string_lossy()
                    .into_owned(),
            ],
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("target path offline");
    assert!(r4.offline);
    assert_eq!(probe.hits(), 0, "library route API must dial ZERO sockets");
}

#[test]
fn r3_p1_2_http_200_schema_errors_and_short_keys_never_disclose_credential() {
    // 1. Long secret returned as an unknown JSON key (literal & \u00XX-escaped) in HTTP 200
    let long_secret = "or-hostile-key-echo-555";
    let s1 = MockServer::start(2, move |idx, _path, _body| {
        let content = if idx == 0 {
            format!(
                "{{\"error_code\":null,\"primary_file\":null,\"line_number\":null,\"failing_test\":null,\"{long_secret}\":1}}"
            )
        } else {
            // \u0068 = 'h'
            "{\"error_code\":null,\"primary_file\":null,\"line_number\":null,\"failing_test\":null,\"or-\\u0068ostile-key-echo-555\":1}".to_owned()
        };
        MockReply::json(
            200,
            json!({
                "model": "openai/gpt-6-luna",
                "choices": [{ "message": { "content": content } }]
            }),
        )
    });
    let c1 = Client::new(Config::default())
        .expect("c1")
        .with_endpoints(s1.url("/api/alpha/decisions"), s1.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(long_secret));
    for _ in 0..2 {
        let err = extract(
            &c1,
            ExtractSchema::FailureV1,
            "some log",
            &ExtractOptions::default(),
        )
        .expect_err("must fail closed on unknown field");
        assert!(
            !err.contains(long_secret),
            "HTTP 200 schema error disclosed secret: {err}"
        );
    }

    // 2. Short (<6 byte) credential echoed in both HTTP 401 and malformed HTTP 200 JSON
    let short_secret = "k123";
    let s2 = MockServer::start(2, move |idx, _path, _body| {
        if idx == 0 {
            MockReply::json(
                401,
                json!({"error": {"message": format!("bad key {short_secret}")}}),
            )
        } else {
            MockReply::json(
                200,
                json!({
                    "model": "openai/gpt-6-luna",
                    "choices": [{ "message": { "content": format!("{{\"touched_crates\":[\"{short_secret}\"],\"uses_unsafe_ffi\":\"{short_secret}\",\"requires_windows_test\":false,\"breaking_api_change\":false}}") } }]
                }),
            )
        }
    });
    let c2 = Client::new(Config::default())
        .expect("c2")
        .with_endpoints(s2.url("/api/alpha/decisions"), s2.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(short_secret));
    let r_401 = extract(
        &c2,
        ExtractSchema::FailureV1,
        "test result: ok. 1 passed; 0 failed;",
        &ExtractOptions::default(),
    )
    .expect("fallback on 401");
    assert!(
        !r_401.error.as_deref().unwrap_or("").contains(short_secret),
        "short secret leaked in 401 error: {:?}",
        r_401.error
    );
    let err_200 = extract(
        &c2,
        ExtractSchema::PrV1,
        "diff --git a/src/lib.rs b/src/lib.rs\n+fn x() {}\n",
        &ExtractOptions::default(),
    )
    .expect_err("bad bool fails closed");
    assert!(
        !err_200.contains(short_secret),
        "short secret leaked in HTTP 200 parse error: {err_200}"
    );
}

#[test]
fn r3_p1_3_cross_line_stateful_rust_tokenizer_unsafe_and_safe_cases() {
    for unsafe_diff in [
        "+unsafe\n+{\n+    raw();\n+}\n",
        "+unsafe /* comment */ fn do_it() {}\n",
        "+unsafe\n+/* outer /* nested */ still comment */\n+impl Send for Handle {}\n",
        "+unsafe\n+trait RawMarker {}\n",
        "+unsafe\n+extern \"C\" {\n+    fn c_call();\n+}\n",
        "+let u = \"http://example.com\"; unsafe{ foo() }\n",
        "+#[link(name = \"kernel32\")]\n",
    ] {
        let pr = extract_pr_v1_offline(unsafe_diff).expect("pr parse");
        assert!(
            pr.uses_unsafe_ffi,
            "must detect unsafe/FFI in:\n{unsafe_diff}"
        );
    }

    for safe_diff in [
        "+let s = \"unsafe { foo() }\";\n",
        "+let b = b\"unsafe fn bar() {}\";\n",
        "+let r = r#\"unsafe {\n+    impl Send for Foo {}\n+}\"#;\n",
        "+let br = br#\"unsafe trait Bad {}\"#;\n",
        "+fn my_unsafe_fn() {}\n",
        "+/* unsafe { /* nested */ fn hidden() {} } */\n+fn safe_fn() {}\n",
    ] {
        let pr = extract_pr_v1_offline(safe_diff).expect("pr parse");
        assert!(
            !pr.uses_unsafe_ffi,
            "must NOT false-positive on:\n{safe_diff}"
        );
    }
}

#[test]
fn r3_p1_4_standalone_and_warning_prefixed_failure_lines_fail_closed() {
    for failing_log in [
        "| linker failed\n",
        "= note: undefined reference to `missing_sym`\n",
        "warning: unused variable: `x`\n  --> src/lib.rs:10:9\n= note: undefined reference to `foo`\n",
        "warning: unused variable: `x`\n  --> src/lib.rs:10:9\n| linker failed\n",
        "::error file=src/lib.rs,line=0::boom\n",
    ] {
        assert!(
            extract_failure_v1_offline(failing_log).is_err(),
            "must fail closed on unresolved failure evidence:\n{failing_log}"
        );
    }
}

#[test]
fn r3_p2_1_producer_emitted_ir_v1_with_line_zero_accepted_when_unresolved() {
    // Authentic `engram-lens ci-slice --format ir` output for `::error file=src/lib.rs,line=0::boom`
    let producer_fixture = r#"{"schema":"ir.v1","stage0_resolved":false,"outcome":"failure","failure":{"error_code":null,"primary_file":"src/lib.rs","line_number":0,"failing_test":null},"stats":{"input_lines":1,"input_bytes":37,"kept_lines":1,"kept_bytes":36,"dropped_lines":0,"ansi_stripped":false,"truncated":false,"truncation_reasons":[],"approx_raw_tokens":10,"approx_emitted_tokens":146,"input_sha256":"ad671230c04c6f5254bb17cc131dbb52ca1ce6c0c85d66532e5add0fd75e99a9"},"anchors":[{"kind":"gha_error","line":1,"text":"::error file=src/lib.rs,line=0::boom"}],"window":"::error file=src/lib.rs,line=0::boom"}"#;

    let server = MockServer::start(1, |_idx, _path, _body| {
        MockReply::json(
            200,
            json!({
                "model": "openai/gpt-6-luna",
                "choices": [{
                    "message": {
                        "content": "{\"error_code\":null,\"primary_file\":\"src/lib.rs\",\"line_number\":null,\"failing_test\":null}"
                    }
                }]
            }),
        )
    });
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"));

    let res = extract(
        &client,
        ExtractSchema::FailureV1,
        producer_fixture,
        &ExtractOptions {
            from_ci_slice: true,
            ..ExtractOptions::default()
        },
    )
    .expect("unresolved producer line_number=0 normalized and extracted");
    assert_eq!(res.backend, ExtractBackend::OpenrouterZdr);
    assert!(!res.stage0_resolved);

    // Resolved envelope with `line_number: 0` MUST still be rejected strictly!
    let resolved_zero =
        producer_fixture.replace("\"stage0_resolved\":false", "\"stage0_resolved\":true");
    assert!(
        extract(
            &client,
            ExtractSchema::FailureV1,
            &resolved_zero,
            &ExtractOptions {
                from_ci_slice: true,
                ..ExtractOptions::default()
            }
        )
        .is_err()
    );
}

// ---------- Terra R4 P1-1..P1-3 & P2-1 Regression Tests ----------

#[test]
fn r4_p1_1_default_playbooks_path_in_protected_home_triggers_zero_sockets() {
    let root = TempDir::new().expect("tempdir");
    let home = root.path().join("protected_home");
    let cwd = root.path().join("open_cwd");
    std::fs::create_dir_all(home.join(".git")).expect("home git");
    std::fs::create_dir_all(home.join(".engram")).expect("engram");
    std::fs::write(home.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(home.join(".agents/playbooks")).expect("playbooks");
    std::fs::write(
        home.join(".agents/playbooks/threat-model.md"),
        "# Threat Model\nConfidential security review guidance.\n",
    )
    .expect("pb");
    std::fs::create_dir_all(home.join(".config/crew")).expect("crew");
    std::fs::write(
        home.join(".config/crew/roles.json"),
        serde_json::to_string(&sample_roles()).expect("roles json"),
    )
    .expect("roles");
    std::fs::create_dir_all(cwd.join(".git")).expect("cwd git");

    let probe = ZeroSocketProbe::start();
    let bin = env!("CARGO_BIN_EXE_decide");
    let out = Command::new(bin)
        .current_dir(&cwd)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env(DECIDE_BASE_URL_ENV, probe.url("/api/alpha/decisions"))
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env(DECIDE_CUSTOM_API_KEY_ENV, "sk-test-default-home-123456")
        .env_remove(DECIDE_OFFLINE_ENV)
        .args(["route", "--brief", "Review auth boundary"])
        .output()
        .expect("run decide route");
    assert!(
        out.status.success(),
        "decide route should succeed offline: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("route json");
    assert_eq!(parsed["offline"], json!(true));
    assert_eq!(parsed["backend"], json!("offline_rust"));
    assert_eq!(
        probe.hits(),
        0,
        "default ~/.agents/playbooks inside .engram/no-egress MUST emit zero sockets"
    );
}

#[cfg(unix)]
#[test]
fn r4_p1_1_symlinked_playbook_entry_in_unprotected_dir_triggers_zero_sockets() {
    use std::os::unix::fs::symlink;

    let root = TempDir::new().expect("tempdir");
    let protected = root.path().join("protected_repo");
    let open_dir = root.path().join("open_playbooks");
    std::fs::create_dir_all(protected.join(".git")).expect("git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
    let secret_pb = protected.join("threat-model.md");
    std::fs::write(&secret_pb, "# Secret Playbook\nProprietary threat info.\n").expect("pb");
    std::fs::create_dir_all(&open_dir).expect("open dir");
    symlink(&secret_pb, open_dir.join("threat-model.md")).expect("symlink");

    let roles_file = root.path().join("roles.json");
    std::fs::write(
        &roles_file,
        serde_json::to_string(&sample_roles()).expect("roles"),
    )
    .expect("write roles");

    let probe = ZeroSocketProbe::start();
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-symlink-pb"),
        );

    let res = route_atom(
        &client,
        "Audit symlink traversal boundary",
        &RouteOptions {
            playbooks_dir: Some(open_dir),
            roles_path: Some(roles_file),
            ..RouteOptions::default()
        },
    )
    .expect("offline fallback");
    assert!(res.offline);
    assert_eq!(res.backend, RouteBackend::OfflineRust);
    assert_eq!(
        probe.hits(),
        0,
        "symlinked .md entry into protected repo MUST emit zero sockets"
    );
}

#[cfg(unix)]
#[test]
fn r4_p1_1_non_utf8_protected_manifest_path_triggers_zero_sockets() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let root = TempDir::new().expect("tempdir");
    let non_utf8_dir = root
        .path()
        .join(OsString::from_vec(b"prot-\xff-repo".to_vec()));
    std::fs::create_dir_all(non_utf8_dir.join(".git")).expect("git");
    std::fs::create_dir_all(non_utf8_dir.join(".engram")).expect("engram");
    std::fs::write(non_utf8_dir.join(".engram/no-egress"), "").expect("sentinel");
    let manifest = non_utf8_dir.join("manifest.json");
    std::fs::write(
        &manifest,
        r#"[{"id":"threat-model","description":"Confidential check","tags":["security"]}]"#,
    )
    .expect("manifest");
    let roles_file = root.path().join("roles.json");
    std::fs::write(
        &roles_file,
        serde_json::to_string(&sample_roles()).expect("roles"),
    )
    .expect("roles");

    let probe = ZeroSocketProbe::start();
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-non-utf8"),
        );

    let res = route_atom(
        &client,
        "Audit security boundary",
        &RouteOptions {
            manifest_path: Some(manifest),
            roles_path: Some(roles_file),
            ..RouteOptions::default()
        },
    )
    .expect("offline fallback");
    assert!(res.offline);
    assert_eq!(res.backend, RouteBackend::OfflineRust);
    assert_eq!(
        probe.hits(),
        0,
        "non-UTF-8 protected manifest path MUST be checked losslessly with zero sockets"
    );
}

#[test]
fn r4_p1_2_encoded_and_boundary_straddling_credentials_never_leak() {
    let secret = "sk-or-v1-secret-9988776655";
    let secret_prefix = "sk-or-v1-se";
    let secret_suffix = "9988776655";
    let pad = "a".repeat(288);
    let straddling_msg = format!("{pad}{secret} trailing-context");

    let server = MockServer::start(4, move |idx, _path, _body| match idx {
        // 0: Chat unrecognized JSON body containing JSON-escaped credential
        // 1: Decisions unrecognized JSON body containing JSON-escaped credential
        0 | 1 => MockReply {
            status: 401,
            body: r#"{"weird":"\u0073k-or-v1-secret-9988776655"}"#.to_owned(),
            delay: Duration::ZERO,
        },
        // 2: Chat recognized error.message with credential straddling 300-char boundary
        // 3: Decisions recognized error.message with credential straddling 300-char boundary
        _ => MockReply::json(401, json!({"error": {"message": straddling_msg}})),
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(secret));

    let chat_unrec = extract(
        &client,
        ExtractSchema::FailureV1,
        "test result: ok. 1 passed; 0 failed;",
        &ExtractOptions::default(),
    )
    .expect("chat fallback");
    let chat_unrec_err = chat_unrec.error.unwrap_or_default();
    assert!(chat_unrec_err.contains("unrecognized error body"));
    assert!(!chat_unrec_err.contains(secret_prefix));
    assert!(!chat_unrec_err.contains(secret_suffix));
    assert!(!chat_unrec_err.contains("\\u0073"));

    let mut q = std::collections::BTreeMap::new();
    q.insert("q".to_owned(), Question::noul("safe?"));
    let req = DecisionRequest {
        text: "hello".to_owned(),
        questions: q,
        media_paths: Vec::new(),
        provider: Some(Provider::OpenRouter),
        model: None,
        timeout_ms: Some(1_000),
    };
    let dec_unrec = client.decide(&req);
    let dec_unrec_err = dec_unrec.error.unwrap_or_default();
    assert!(dec_unrec_err.contains("unrecognized error body"));
    assert!(!dec_unrec_err.contains(secret_prefix));
    assert!(!dec_unrec_err.contains(secret_suffix));
    assert!(!dec_unrec_err.contains("\\u0073"));

    let chat_straddle = extract(
        &client,
        ExtractSchema::FailureV1,
        "test result: ok. 1 passed; 0 failed;",
        &ExtractOptions::default(),
    )
    .expect("chat straddle fallback");
    let chat_straddle_err = chat_straddle.error.unwrap_or_default();
    assert!(
        chat_straddle_err.contains("[REDACTED]"),
        "expected redaction before truncation: {chat_straddle_err}"
    );
    assert!(!chat_straddle_err.contains(secret_prefix));
    assert!(!chat_straddle_err.contains(secret_suffix));

    let dec_straddle = client.decide(&req);
    let dec_straddle_err = dec_straddle.error.unwrap_or_default();
    assert!(
        dec_straddle_err.contains("[REDACTED]"),
        "expected redaction before truncation: {dec_straddle_err}"
    );
    assert!(!dec_straddle_err.contains(secret_prefix));
    assert!(!dec_straddle_err.contains(secret_suffix));
}

#[test]
fn r4_p1_3_hunk_boundary_multiline_raw_abi_and_cargo_ffi_deps() {
    let unsafe_diffs = [
        // Real unified diff whose hunk starts inside a pre-hunk multiline string closed on context
        "diff --git a/src/lib.rs b/src/lib.rs\n\
         --- a/src/lib.rs\n\
         +++ b/src/lib.rs\n\
         @@ -10,4 +10,6 @@\n\
          still inside multiline string\n\
          \";\n\
         +unsafe { core::ptr::read(p); }\n",
        // Added line closes pre-hunk multiline string, followed by unsafe
        "diff --git a/src/lib.rs b/src/lib.rs\n\
         @@ -10,2 +10,5 @@\n\
         +    closing_pre_hunk\";\n\
         +unsafe { raw(); }\n",
        // Added line closes pre-hunk multiline string AND a later line opens a new multiline string
        "diff --git a/src/lib.rs b/src/lib.rs\n\
         @@ -10,2 +10,6 @@\n\
         +    closing_pre_hunk\";\n\
         +unsafe { raw(); }\n\
         +let next_multi = \"continues_after_hunk\n",
        // Raw ABI literals
        "diff --git a/src/ffi.rs b/src/ffi.rs\n@@ -1,1 +1,2 @@\n+extern r\"C\" fn c_abi() {}\n",
        "diff --git a/src/ffi.rs b/src/ffi.rs\n@@ -1,1 +1,2 @@\n+extern r#\"system\"# fn win_abi() {}\n",
        // Cargo.toml FFI dependency addition
        "diff --git a/Cargo.toml b/Cargo.toml\n@@ -10,2 +10,3 @@\n+windows-sys = { version = \"0.59\" }\n",
    ];
    for diff in unsafe_diffs {
        let pr = extract_pr_v1_offline(diff).expect("pr parse");
        assert!(pr.uses_unsafe_ffi, "must detect unsafe/FFI in:\n{diff}");
    }

    let safe_diffs = [
        // String literal mentioning "unsafe ffi" inside a .rs diff
        "diff --git a/src/lib.rs b/src/lib.rs\n@@ -1,1 +1,2 @@\n+let msg = \"unsafe ffi\";\n",
        // Legitimate multiline raw string inside a .rs hunk
        "diff --git a/src/lib.rs b/src/lib.rs\n@@ -1,1 +1,4 @@\n+let r = r#\"unsafe {\n+    raw();\n+}\"#;\n",
    ];
    for diff in safe_diffs {
        let pr = extract_pr_v1_offline(diff).expect("pr parse");
        assert!(!pr.uses_unsafe_ffi, "must NOT false-positive on:\n{diff}");
    }
}

#[test]
fn r4_p2_1_warning_source_snippet_with_marker_is_clean_while_failure_notes_fail_closed() {
    let benign_warning_log = "\
warning: unused variable: `msg`
  --> src/lib.rs:12:9
   |
12 |     let msg = \"linker failed\";
   |         ^^^ help: if this is intentional, prefix it with an underscore: `_msg`
   |
   = note: `#[warn(unused_variables)]` on by default

    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.42s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
    let clean = extract_failure_v1_offline(benign_warning_log)
        .expect("warning snippet containing 'linker failed' in a green build must stay clean");
    assert!(clean.is_all_null(), "expected all-null clean: {clean:?}");

    for real_failure in [
        "| linker failed\n",
        "warning: unused variable: `x`\n  --> src/lib.rs:10:9\n| linker failed\n",
        "warning: unused variable: `x`\n  --> src/lib.rs:10:9\n= note: undefined reference to `foo`\n",
    ] {
        assert!(
            extract_failure_v1_offline(real_failure).is_err(),
            "real failure note MUST still fail closed:\n{real_failure}"
        );
    }
}
