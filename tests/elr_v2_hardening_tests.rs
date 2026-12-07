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
    load_playbooks, load_roles_catalog, parse_strict_data, rerank_engram, route_atom,
    route_with_catalogs, validate_base_url, validate_base_url_with_policy,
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
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("roles.json");
    std::fs::write(
        &path,
        serde_json::to_string(&json!({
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
        .expect("serialize sample roles"),
    )
    .expect("write sample roles");
    load_roles_catalog(Some(&path)).expect("load verified roles")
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
    assert_eq!(e1, "provider rejected credentials");
    assert!(!e1.contains("401"), "numeric status must not leak: {e1}");
    assert!(!e1.contains(secret), "secret leaked in direct error: {e1}");
    assert!(!e1.contains("bad Bearer"), "provider body echoed: {e1}");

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
        e2.contains("provider rate-limited"),
        "expected static rate-limit category: {e2}"
    );
    assert!(!e2.contains("429"), "numeric status must not leak: {e2}");
    assert!(
        !e2.contains(secret),
        "secret leaked in failover error: {e2}"
    );
    assert!(
        !e2.contains("rate limit for key"),
        "provider body echoed: {e2}"
    );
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
    assert_eq!(
        or_resp.error.as_deref(),
        Some("provider returned unexpected redirect")
    );
    assert!(
        !or_resp.error.as_deref().unwrap_or("").contains("302"),
        "redirect diagnostic must not interpolate status code"
    );

    let gem_resp = client.decide(&DecisionRequest {
        text: "hello".to_owned(),
        questions,
        provider: Some(Provider::Gemini),
        ..DecisionRequest::default()
    });
    assert!(!gem_resp.ok);
    assert_eq!(
        gem_resp.error.as_deref(),
        Some("provider returned unexpected redirect")
    );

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
    assert_eq!(e1, "provider rejected credentials");
    assert!(!e1.contains("401"), "numeric status must not leak: {e1}");
    assert!(!e1.contains(secret), "escaped secret leaked in 401: {e1}");
    assert!(!e1.contains("invalid bearer"), "provider body echoed: {e1}");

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
    assert!(
        e2.contains("provider rate-limited"),
        "expected static rate-limit category: {e2}"
    );
    assert!(!e2.contains("429"), "numeric status must not leak: {e2}");
    assert!(!e2.contains(secret), "escaped secret leaked in 429: {e2}");
    assert!(!e2.contains("429 for"), "provider body echoed: {e2}");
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
    assert_eq!(chat_unrec_err, "provider rejected credentials");
    assert!(!chat_unrec_err.contains("401"));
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
    assert_eq!(dec_unrec_err, "provider rejected credentials");
    assert!(!dec_unrec_err.contains("401"));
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
    assert_eq!(chat_straddle_err, "provider rejected credentials");
    assert!(!chat_straddle_err.contains("401"));
    assert!(!chat_straddle_err.contains(secret_prefix));
    assert!(!chat_straddle_err.contains(secret_suffix));
    assert!(!chat_straddle_err.contains("trailing-context"));

    let dec_straddle = client.decide(&req);
    let dec_straddle_err = dec_straddle.error.unwrap_or_default();
    assert_eq!(dec_straddle_err, "provider rejected credentials");
    assert!(!dec_straddle_err.contains("401"));
    assert!(!dec_straddle_err.contains(secret_prefix));
    assert!(!dec_straddle_err.contains(secret_suffix));
    assert!(!dec_straddle_err.contains("trailing-context"));
}

#[test]
fn r4_p1_3_hunk_boundary_multiline_raw_abi_and_cargo_ffi_deps() {
    let unsafe_diffs = [
        // Real unified diff whose hunk starts inside a pre-hunk multiline string closed on context
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,4 +10,6 @@\n",
            " still inside multiline string\n",
            " \";\n",
            "+unsafe { core::ptr::read(p); }\n",
        ),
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

// ---------- Terra R5 P1-1..P1-4 & P2-1..P2-2 Regression Tests ----------

#[test]
fn r5_p1_1_public_catalog_loaders_propagate_no_egress_into_route_with_catalogs() {
    let root = TempDir::new().expect("tempdir");
    let protected = root.path().join("protected_repo");
    let open = root.path().join("open_repo");
    std::fs::create_dir_all(protected.join(".git")).expect("prot git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(open.join(".git")).expect("open git");

    let prot_manifest = protected.join("manifest.json");
    std::fs::write(
        &prot_manifest,
        r#"[{"id":"threat-model","description":"Confidential repo threat playbook","tags":["security"]}]"#,
    )
    .expect("manifest");
    let prot_roles_path = protected.join("roles.json");
    std::fs::write(
        &prot_roles_path,
        serde_json::to_string(&sample_roles()).expect("roles"),
    )
    .expect("write prot roles");
    let empty_prot_dir = protected.join("empty_playbooks");
    std::fs::create_dir_all(&empty_prot_dir).expect("empty prot dir");

    let probe = ZeroSocketProbe::start();
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new("or-r5-p1-1-key"));

    // 1. Protected manifest via public `load_playbooks` -> default `RouteOptions` -> zero sockets
    let prot_pbs = load_playbooks(Some(&prot_manifest), None).expect("load protected manifest");
    assert!(
        prot_pbs.iter().all(|p| p.no_egress_reason().is_some()),
        "loaded playbooks must retain no-egress provenance"
    );
    let r1 = route_with_catalogs(
        &client,
        "Audit auth boundary",
        &prot_pbs,
        &sample_roles(),
        &RouteOptions::default(),
        Instant::now(),
    )
    .expect("offline route from protected playbooks");
    assert!(r1.offline);
    assert_eq!(r1.backend, RouteBackend::OfflineRust);

    // 2. Protected roles via public `load_roles_catalog` -> default `RouteOptions` -> zero sockets
    let prot_roles = load_roles_catalog(Some(&prot_roles_path)).expect("load protected roles");
    assert!(prot_roles.no_egress_reason().is_some());
    let r2 = route_with_catalogs(
        &client,
        "Audit auth boundary",
        &builtin_playbooks(),
        &prot_roles,
        &RouteOptions::default(),
        Instant::now(),
    )
    .expect("offline route from protected roles");
    assert!(r2.offline);
    assert_eq!(r2.backend, RouteBackend::OfflineRust);

    // 3. Empty protected playbooks_dir via public `load_playbooks` fails closed (cannot drop sentinel)
    assert!(
        load_playbooks(None, Some(&empty_prot_dir)).is_err(),
        "empty protected dir must not discard no-egress provenance"
    );

    // 4. Symlinked .md inside an open dir pointing into protected repo -> zero sockets
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let open_pb_dir = open.join("playbooks");
        std::fs::create_dir_all(&open_pb_dir).expect("open pb dir");
        let secret_md = protected.join("secret-guide.md");
        std::fs::write(&secret_md, "# Secret Guide\nPrivate guidance.\n").expect("secret md");
        symlink(&secret_md, open_pb_dir.join("secret-guide.md")).expect("symlink");

        let sym_pbs = load_playbooks(None, Some(&open_pb_dir)).expect("load symlinked dir");
        assert!(sym_pbs.iter().all(|p| p.no_egress_reason().is_some()));
        let r3 = route_with_catalogs(
            &client,
            "Audit auth boundary",
            &sym_pbs,
            &sample_roles(),
            &RouteOptions::default(),
            Instant::now(),
        )
        .expect("offline route from symlinked playbook");
        assert!(r3.offline);
        assert_eq!(r3.backend, RouteBackend::OfflineRust);
    }

    assert_eq!(
        probe.hits(),
        0,
        "public catalog loaders composed with route_with_catalogs MUST emit zero sockets"
    );
}

#[test]
fn r5_p1_1_public_default_catalog_loaders_composed_with_route_with_catalogs_zero_sockets() {
    if std::env::var_os("R5_PROTECTED_HOME_CHILD").is_some() {
        let probe = ZeroSocketProbe::start();
        let client = Client::new(Config::default())
            .expect("client")
            .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
            .with_api_key(Provider::OpenRouter, SecretString::new("or-r5-home-key"));

        let default_pbs = load_playbooks(None, None).expect("default playbooks");
        assert!(default_pbs.iter().all(|p| p.no_egress_reason().is_some()));
        let r_pb = route_with_catalogs(
            &client,
            "Review auth boundary",
            &default_pbs,
            &sample_roles(),
            &RouteOptions::default(),
            Instant::now(),
        )
        .expect("offline route from default playbooks");
        assert!(r_pb.offline);
        assert_eq!(r_pb.backend, RouteBackend::OfflineRust);

        let default_roles = load_roles_catalog(None).expect("default roles");
        assert!(default_roles.no_egress_reason().is_some());
        let r_roles = route_with_catalogs(
            &client,
            "Review auth boundary",
            &builtin_playbooks(),
            &default_roles,
            &RouteOptions::default(),
            Instant::now(),
        )
        .expect("offline route from default roles");
        assert!(r_roles.offline);
        assert_eq!(r_roles.backend, RouteBackend::OfflineRust);

        assert_eq!(
            probe.hits(),
            0,
            "default protected catalogs emitted sockets"
        );
        return;
    }

    let root = TempDir::new().expect("tempdir");
    let home = root.path().join("protected_home");
    let cwd = root.path().join("open_cwd");
    std::fs::create_dir_all(home.join(".git")).expect("home git");
    std::fs::create_dir_all(home.join(".engram")).expect("engram");
    std::fs::write(home.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(home.join(".agents/playbooks")).expect("playbooks");
    std::fs::write(
        home.join(".agents/playbooks/threat-model.md"),
        "# Threat Model\nPrivate security guidance.\n",
    )
    .expect("pb");
    std::fs::create_dir_all(home.join(".config/crew")).expect("crew");
    std::fs::write(
        home.join(".config/crew/roles.json"),
        serde_json::to_string(&sample_roles()).expect("roles"),
    )
    .expect("roles");
    std::fs::create_dir_all(cwd.join(".git")).expect("cwd git");

    let exe = std::env::current_exe().expect("test binary");
    let out = Command::new(exe)
        .current_dir(&cwd)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("R5_PROTECTED_HOME_CHILD", "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .args([
            "--exact",
            "r5_p1_1_public_default_catalog_loaders_composed_with_route_with_catalogs_zero_sockets",
            "--nocapture",
        ])
        .output()
        .expect("spawn child test");
    assert!(
        out.status.success(),
        "child test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn r5_p2_2_unreadable_playbook_entry_fails_closed_with_zero_sockets() {
    let root = TempDir::new().expect("tempdir");
    let pb_dir = root.path().join("playbooks");
    std::fs::create_dir_all(&pb_dir).expect("pb dir");
    std::fs::write(pb_dir.join("good.md"), "# Good\nValid playbook.\n").expect("good md");
    // Cross-platform unreadable `.md` entry: a subdirectory named `broken.md` fails `read_to_string`.
    std::fs::create_dir_all(pb_dir.join("broken.md")).expect("dir named broken.md");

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
        .with_api_key(Provider::OpenRouter, SecretString::new("or-r5-p2-2-key"));

    assert!(
        load_playbooks(None, Some(&pb_dir)).is_err(),
        "unreadable .md entry must fail closed instead of producing empty description"
    );
    assert!(
        route_atom(
            &client,
            "Audit error handling",
            &RouteOptions {
                playbooks_dir: Some(pb_dir),
                roles_path: Some(roles_file),
                ..RouteOptions::default()
            },
        )
        .is_err(),
        "route_atom must fail closed on unreadable .md entry"
    );
    assert_eq!(
        probe.hits(),
        0,
        "unreadable playbook entry MUST fail closed with zero sockets"
    );
}

fn assert_no_secret_fragments(label: &str, err: &str, secret: &str, prefix: &str, suffix: &str) {
    assert!(!err.is_empty(), "{label}: expected non-empty diagnostic");
    for forbidden in [secret, prefix, suffix, "alpha9988", "lpha9988", "\\u0061"] {
        assert!(
            !err.contains(forbidden),
            "{label}: diagnostic leaked {forbidden:?}: {err}"
        );
    }
}

#[test]
fn r5_p1_2_non_200_partial_and_multiply_encoded_errors_never_echo_secrets() {
    let secret = "sk-or-v1-alpha9988-omega7766";
    let prefix = "sk-or-v1-alpha";
    let suffix = "omega7766";
    let multi_encoded = r#"{"error":{"message":"bad key sk-or-v1-\\u0061lpha9988-omega7766"}}"#;
    let partial_echo =
        format!(r#"{{"error":{{"message":"invalid prefix {prefix} and suffix {suffix}"}}}}"#);

    let server = MockServer::start(4, move |idx, _path, _body| match idx {
        0 | 1 => MockReply {
            status: 401,
            body: partial_echo.clone(),
            delay: Duration::ZERO,
        },
        _ => MockReply {
            status: 401,
            body: multi_encoded.to_owned(),
            delay: Duration::ZERO,
        },
    });
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(secret));

    let mut q = std::collections::BTreeMap::new();
    q.insert("q".to_owned(), Question::noul("ok?"));
    let req = DecisionRequest {
        text: "hello".to_owned(),
        questions: q,
        media_paths: Vec::new(),
        provider: Some(Provider::OpenRouter),
        model: None,
        timeout_ms: Some(1_000),
    };

    for label in ["chat-401-partial", "chat-401-multi"] {
        let chat = extract(
            &client,
            ExtractSchema::FailureV1,
            "test result: ok. 1 passed; 0 failed;",
            &ExtractOptions::default(),
        )
        .expect("chat 401 fallback");
        assert_no_secret_fragments(
            label,
            chat.error.as_deref().unwrap_or(""),
            secret,
            prefix,
            suffix,
        );
        let dec = client.decide(&req);
        assert!(!dec.ok);
        assert_no_secret_fragments(
            &format!("decisions-{label}"),
            dec.error.as_deref().unwrap_or(""),
            secret,
            prefix,
            suffix,
        );
    }
}

#[test]
fn r5_p1_2_http_200_parse_and_schema_errors_never_echo_secrets() {
    let secret = "sk-or-v1-alpha9988-omega7766";
    let prefix = "sk-or-v1-alpha";
    let suffix = "omega7766";
    let malformed_200 = format!("not-json {prefix} {secret} {suffix}");
    let bad_answer_type_200 = json!({
        "answers": { "q": { "type": format!("{prefix}\n\t{suffix}") } }
    })
    .to_string();
    let bad_block_reason_200 = json!({
        "prompt_feedback": {
            "block_reason": format!("BLOCK_{prefix}"),
            "block_reason_message": format!("detail {suffix}")
        }
    })
    .to_string();
    let bad_chat_schema_200 = json!({
        "model": "openai/gpt-6-luna",
        "choices": [{
            "message": {
                "content": format!(
                    r#"{{"touched_crates":[],"uses_unsafe_ffi":"{prefix}\n{suffix}","requires_windows_test":false,"breaking_api_change":false}}"#
                )
            }
        }]
    })
    .to_string();

    let server = MockServer::start(5, move |idx, _path, _body| match idx {
        0 | 1 => MockReply {
            status: 200,
            body: malformed_200.clone(),
            delay: Duration::ZERO,
        },
        2 => MockReply {
            status: 200,
            body: bad_answer_type_200.clone(),
            delay: Duration::ZERO,
        },
        3 => MockReply {
            status: 200,
            body: bad_chat_schema_200.clone(),
            delay: Duration::ZERO,
        },
        _ => MockReply {
            status: 200,
            body: bad_block_reason_200.clone(),
            delay: Duration::ZERO,
        },
    });
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(secret));

    let req = DecisionRequest {
        text: "hello".to_owned(),
        questions: std::collections::BTreeMap::from([("q".to_owned(), Question::noul("ok?"))]),
        media_paths: Vec::new(),
        provider: Some(Provider::OpenRouter),
        model: None,
        timeout_ms: Some(1_000),
    };

    let e0 = extract(
        &client,
        ExtractSchema::FailureV1,
        "test result: ok. 1 passed; 0 failed;",
        &ExtractOptions::default(),
    )
    .expect_err("chat 200 malformed fails closed");
    assert_no_secret_fragments("chat-200-malformed", &e0, secret, prefix, suffix);

    for label in ["decisions-200-malformed", "decisions-200-unknown-type"] {
        let d = client.decide(&req);
        assert!(!d.ok);
        assert_no_secret_fragments(
            label,
            d.error.as_deref().unwrap_or(""),
            secret,
            prefix,
            suffix,
        );
    }

    let e3 = extract(
        &client,
        ExtractSchema::PrV1,
        "diff --git a/src/lib.rs b/src/lib.rs\n+fn x() {}\n",
        &ExtractOptions::default(),
    )
    .expect_err("chat 200 wrong-type fails closed");
    assert_no_secret_fragments("chat-200-pr-wrong-type", &e3, secret, prefix, suffix);

    let d4 = client.decide(&req);
    assert!(!d4.ok);
    assert_no_secret_fragments(
        "decisions-200-block-reason",
        d4.error.as_deref().unwrap_or(""),
        secret,
        prefix,
        suffix,
    );
}

#[test]
fn r5_p1_3_sound_hunk_boundary_lexer_catches_balanced_inversion_and_respects_context() {
    let must_detect_unsafe = [
        // Terra R5 exact balanced-inversion false-negative repro (added text, added closer,
        // added unsafe block, added opening quote — balanced under naive Code start!)
        "diff --git a/src/lib.rs b/src/lib.rs\n\
         --- a/src/lib.rs\n\
         +++ b/src/lib.rs\n\
         @@ -10,2 +10,6 @@\n\
         +    still inside pre-hunk multiline string\n\
         +    \";\n\
         +unsafe { core::ptr::read(p); }\n\
         +let next = \"\n",
        // Added closer NOT the first added line, preceded by context inside pre-hunk string
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -20,3 +20,7 @@\n",
            " still inside pre-hunk string\n",
            "+more string text\n",
            "+end\";\n",
            "+unsafe { raw(); }\n",
            "+let again = \"\n",
        ),
        // Raw string balanced inversion (r#" ... "#;)
        "diff --git a/src/lib.rs b/src/lib.rs\n\
         --- a/src/lib.rs\n\
         +++ b/src/lib.rs\n\
         @@ -30,2 +30,6 @@\n\
         +    raw text\n\
         +    \"#;\n\
         +unsafe { raw(); }\n\
         +let next_raw = r#\"\n",
        // Pre-hunk block comment containing an unclosed quote before `*/`
        "diff --git a/src/lib.rs b/src/lib.rs\n\
         --- a/src/lib.rs\n\
         +++ b/src/lib.rs\n\
         @@ -40,2 +40,6 @@\n\
         +    don't forget \"quote in comment\n\
         +    */\n\
         +unsafe { raw(); }\n\
         +let s = \"\n",
    ];
    for diff in must_detect_unsafe {
        let pr = extract_pr_v1_offline(diff).expect("pr parse");
        assert!(
            pr.uses_unsafe_ffi,
            "sound hunk lexer MUST detect unsafe in:\n{diff}"
        );
    }

    let must_stay_safe = [
        // Terra R5 exact context-bounded multiline string false-positive repro
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " let s = \"\n",
            "+unsafe { raw(); }\n",
            " \";\n",
        ),
        // Context-bounded multiline raw string
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -15,3 +15,4 @@\n",
            " let r = r#\"\n",
            "+unsafe { raw(); }\n",
            " \"#;\n",
        ),
        // Normal single-line string literal at mid-file hunk
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -25,1 +25,2 @@\n",
            "+let s = \"unsafe { foo() }\";\n",
        ),
        // Unchanged context unsafe block with benign added line
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -35,3 +35,4 @@\n",
            " unsafe { old(); }\n",
            "+let benign = 1;\n",
        ),
    ];
    for diff in must_stay_safe {
        let pr = extract_pr_v1_offline(diff).expect("pr parse");
        assert!(
            !pr.uses_unsafe_ffi,
            "sound hunk lexer MUST NOT false-positive on:\n{diff}"
        );
    }
}

#[test]
fn r5_p1_4_renamed_cargo_deps_and_cargo_lock_ffi_markers() {
    let must_detect = [
        // Terra R5 exact renamed inline dependency repro
        "diff --git a/Cargo.toml b/Cargo.toml\n\
         --- a/Cargo.toml\n\
         +++ b/Cargo.toml\n\
         @@ -10,2 +10,3 @@\n\
         +sys = { package = \"windows-sys\", version = \"0.59\" }\n",
        // Table-style renamed dependency
        "diff --git a/Cargo.toml b/Cargo.toml\n\
         @@ -10,2 +10,4 @@\n\
         +[dependencies.sys]\n\
         +package = \"windows-sys\"\n\
         +version = \"0.59\"\n",
        // Dotted renamed dependency
        "diff --git a/Cargo.toml b/Cargo.toml\n\
         @@ -10,1 +10,2 @@\n\
         +sys.package = \"libc\"\n",
        // Table header dependency
        "diff --git a/Cargo.toml b/Cargo.toml\n\
         @@ -10,1 +10,3 @@\n\
         +[target.'cfg(windows)'.dependencies.windows-sys]\n\
         +version = \"0.59\"\n",
        // Terra R5 exact Cargo.lock package name addition
        "diff --git a/Cargo.lock b/Cargo.lock\n\
         --- a/Cargo.lock\n\
         +++ b/Cargo.lock\n\
         @@ -100,2 +100,7 @@\n\
         +[[package]]\n\
         +name = \"windows-sys\"\n\
         +version = \"0.59.0\"\n",
        // Cargo.lock dependency entry addition
        "diff --git a/Cargo.lock b/Cargo.lock\n\
         @@ -50,2 +50,3 @@\n\
         + \"libc 0.2.155\",\n",
    ];
    for diff in must_detect {
        let pr = extract_pr_v1_offline(diff).expect("pr parse");
        assert!(pr.uses_unsafe_ffi, "must detect Cargo FFI dep in:\n{diff}");
    }

    let must_ignore = [
        // Commented-out renamed dependency in Cargo.toml
        "diff --git a/Cargo.toml b/Cargo.toml\n\
         @@ -10,1 +10,2 @@\n\
         +# sys = { package = \"windows-sys\", version = \"0.59\" }\n",
        // Unrelated prose in Cargo.toml description mentioning package = "windows-sys"
        "diff --git a/Cargo.toml b/Cargo.toml\n\
         @@ -1,2 +1,3 @@\n\
         +description = \"example showing package = \\\"windows-sys\\\"\"\n",
        // Commented-out Cargo.lock entry and safe crate
        "diff --git a/Cargo.lock b/Cargo.lock\n\
         @@ -10,1 +10,4 @@\n\
         +# name = \"windows-sys\"\n\
         +[[package]]\n\
         +name = \"serde\"\n",
    ];
    for diff in must_ignore {
        let pr = extract_pr_v1_offline(diff).expect("pr parse");
        assert!(
            !pr.uses_unsafe_ffi,
            "must ignore comments/prose in:\n{diff}"
        );
    }
}

#[test]
fn r5_p2_1_warning_source_snippet_with_panicked_at_stays_clean_while_real_panics_fail() {
    // Terra R5 exact repro: numbered warning source snippet containing "panicked at"
    let benign_warning_with_panic_literal = "\
warning: unused variable: `msg`
  --> src/lib.rs:12:9
   |
12 |     let msg = \"panicked at\";
   |         ^^^ help: if this is intentional, prefix it with an underscore: `_msg`
   |
   = note: `#[warn(unused_variables)]` on by default

    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.42s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
    let clean = extract_failure_v1_offline(benign_warning_with_panic_literal)
        .expect("warning source snippet with 'panicked at' must stay clean");
    assert!(clean.is_all_null(), "expected all-null clean: {clean:?}");

    // Real warning-adjacent panic outside a numbered source gutter MUST still be extracted!
    let real_panic_after_warning = "\
warning: unused variable: `x`
  --> src/lib.rs:10:9
thread 'tests::boom' panicked at src/lib.rs:42:9:
assertion failed: false
";
    let parsed = extract_failure_v1_offline(real_panic_after_warning)
        .expect("real panic after warning must parse");
    assert_eq!(parsed.primary_file.as_deref(), Some("src/lib.rs"));
    assert_eq!(parsed.line_number, Some(42));
    assert_eq!(parsed.failing_test.as_deref(), Some("boom"));

    // Standalone panic without parseable file/line/test MUST fail closed!
    assert!(
        extract_failure_v1_offline("thread 'main' panicked at unexpected failure\n").is_err(),
        "unstructured panic must fail closed"
    );
}

// ---------- Terra R6 P1-1..P1-5 & P2-1 Regression Tests ----------

#[test]
fn r6_p1_1_playbooks_serde_roundtrip_preserves_no_egress_and_dials_zero_sockets() {
    let probe = ZeroSocketProbe::start();
    let root = TempDir::new().expect("tempdir");
    let protected = root.path().join("protected-repo");
    let open = root.path().join("open-repo");
    std::fs::create_dir_all(protected.join(".git")).expect("prot git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(open.join(".git")).expect("open git");

    let prot_pb_dir = protected.join("playbooks");
    std::fs::create_dir_all(&prot_pb_dir).expect("pb dir");
    std::fs::write(
        prot_pb_dir.join("threat-model.md"),
        "# Threat Model\nProprietary protected guidance.\n",
    )
    .expect("pb md");

    let live_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"));

    let loaded_pbs = load_playbooks(None, Some(&prot_pb_dir)).expect("load protected playbooks");
    assert!(loaded_pbs.iter().all(|pb| pb.no_egress_reason().is_some()));
    let pb_json = serde_json::to_string(&loaded_pbs).expect("serialize playbooks");
    let round_tripped_pbs: Vec<engram_reflex::PlaybookSpec> =
        serde_json::from_str(&pb_json).expect("deserialize playbooks");
    assert!(
        round_tripped_pbs
            .iter()
            .all(|pb| pb.no_egress_reason().is_some() && !pb.is_egress_allowed()),
        "serde round-trip MUST preserve no_egress_reason and fail closed on PlaybookSpec"
    );
    let r_pb = route_with_catalogs(
        &live_client,
        "Audit protected threat model",
        &round_tripped_pbs,
        &sample_roles(),
        &RouteOptions::default(),
        Instant::now(),
    )
    .expect("route round-tripped playbooks offline");
    assert!(r_pb.offline);
    assert_eq!(r_pb.backend, RouteBackend::OfflineRust);

    let cached_manifest = open.join("cached-manifest.json");
    std::fs::write(&cached_manifest, &pb_json).expect("write cached manifest");
    let reloaded_pbs =
        load_playbooks(Some(&cached_manifest), None).expect("reload cached manifest");
    let r_cached = route_with_catalogs(
        &live_client,
        "Audit cached manifest",
        &reloaded_pbs,
        &sample_roles(),
        &RouteOptions::default(),
        Instant::now(),
    )
    .expect("route cached manifest offline");
    assert!(r_cached.offline);
    assert_eq!(r_cached.backend, RouteBackend::OfflineRust);
    assert_eq!(
        probe.hits(),
        0,
        "serde round-tripped protected playbooks MUST dial zero sockets"
    );
}

#[test]
fn r6_p1_1_roles_serde_roundtrip_preserves_no_egress_and_dials_zero_sockets() {
    let probe = ZeroSocketProbe::start();
    let root = TempDir::new().expect("tempdir");
    let protected = root.path().join("protected-repo");
    std::fs::create_dir_all(protected.join(".git")).expect("prot git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");

    let prot_roles_path = protected.join("roles.json");
    std::fs::write(
        &prot_roles_path,
        serde_json::to_string(&sample_roles()).unwrap(),
    )
    .expect("prot roles");

    let live_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"));

    let loaded_roles = load_roles_catalog(Some(&prot_roles_path)).expect("load protected roles");
    assert!(loaded_roles.no_egress_reason().is_some());
    let roles_json = serde_json::to_string(&loaded_roles).expect("serialize roles");
    let round_tripped_roles: RolesCatalog =
        serde_json::from_str(&roles_json).expect("deserialize roles");
    assert!(
        round_tripped_roles.no_egress_reason().is_some()
            && !round_tripped_roles.is_egress_allowed(),
        "serde round-trip MUST preserve no_egress_reason and fail closed on RolesCatalog"
    );
    let r_roles = route_with_catalogs(
        &live_client,
        "Check role floor",
        &builtin_playbooks(),
        &round_tripped_roles,
        &RouteOptions::default(),
        Instant::now(),
    )
    .expect("route round-tripped roles offline");
    assert!(r_roles.offline);
    assert_eq!(r_roles.backend, RouteBackend::OfflineRust);

    // Round-tripping an empty absent catalog MUST NOT forge `absent: true` via Deserialize.
    let absent_json = serde_json::to_string(&RolesCatalog::absent()).expect("serialize absent");
    let absent_rt: RolesCatalog = serde_json::from_str(&absent_json).expect("deserialize absent");
    assert!(!absent_rt.is_absent() && !absent_rt.is_egress_allowed());
    assert!(
        route_with_catalogs(
            &live_client,
            "Check deserialized absent roles",
            &builtin_playbooks(),
            &absent_rt,
            &RouteOptions::default(),
            Instant::now(),
        )
        .is_err(),
        "deserialized empty RolesCatalog MUST fail validation with zero sockets"
    );
    assert_eq!(
        probe.hits(),
        0,
        "serde round-tripped protected roles MUST dial zero sockets"
    );
}

#[test]
fn r6_p1_2_route_validation_diagnostics_never_echo_provider_numbers() {
    let manifest_dir = TempDir::new().expect("tempdir");
    let manifest_path = manifest_dir.path().join("manifest.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_string(&json!([{
            "id": "threat-model",
            "description": "Security review",
            "tags": ["security"]
        }]))
        .expect("manifest json"),
    )
    .expect("write manifest");
    let playbooks = load_playbooks(Some(&manifest_path), None).expect("load verified playbooks");
    let mk_reply = |pb_ans: Value, risk_ans: Value| {
        json!({
            "model": DEFAULT_ROUTE_MODEL,
            "answers": {
                "pb_0": pb_ans,
                "elevated_safety_risk": risk_ans,
                "requires_winvm": { "type": "noul", "noul": 0.1 }
            }
        })
    };
    let ok_score = json!({ "type": "score", "score": 2.0 });
    let ok_noul = json!({ "type": "noul", "noul": 0.1 });
    let cases = [
        (
            "out-of-range-score",
            mk_reply(
                json!({ "type": "score", "score": 1234567890123456.0 }),
                ok_noul.clone(),
            ),
            "1234567890123456",
        ),
        (
            "negative-score",
            mk_reply(
                json!({ "type": "score", "score": -98765.25 }),
                ok_noul.clone(),
            ),
            "98765",
        ),
        (
            "out-of-range-noul",
            mk_reply(
                ok_score.clone(),
                json!({ "type": "noul", "noul": 9876543210987654.0 }),
            ),
            "9876543210987654",
        ),
        (
            "negative-noul",
            mk_reply(ok_score, json!({ "type": "noul", "noul": -443322.5 })),
            "443322",
        ),
        (
            "wrong-answer-type",
            mk_reply(
                json!({ "type": "choice", "choice": "secret_echo_val" }),
                ok_noul,
            ),
            "choice",
        ),
    ];

    for (label, reply, forbidden_fragment) in cases {
        let server = MockServer::start(1, move |_idx, _path, _body| {
            MockReply::json(200, reply.clone())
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
        .expect("fallback on invalid route response");
        assert!(res.fallback_used, "{label}: expected fallback");
        assert!(
            res.risk_flags.contains(&"safety_unverified".to_owned()),
            "{label}: expected safety_unverified"
        );
        let err = res.error.as_deref().unwrap_or("");
        assert!(!err.is_empty(), "{label}: expected fixed diagnostic error");
        assert!(
            !err.contains(forbidden_fragment),
            "{label}: diagnostic echoed provider value ({forbidden_fragment:?}): {err}"
        );
    }
}

#[test]
fn r6_p1_3_cross_line_added_token_provenance_for_unsafe_and_extern() {
    let must_detect = [
        // Terra R6 exact repro: added `unsafe` before unchanged context `{`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " fn x() {\n",
            "+unsafe\n",
            " { core::ptr::read(p); }\n",
            " }\n",
        ),
        // Added `unsafe` before unchanged context `fn`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            "+unsafe\n",
            " fn raw() {}\n",
        ),
        // Unchanged context `unsafe` before added `fn`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " unsafe\n",
            "+fn raw() {}\n",
        ),
        // Unchanged context `unsafe` before added `{`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " unsafe\n",
            "+{ core::ptr::read(p); }\n",
        ),
        // Added `extern` before unchanged `"C"` ABI
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            "+extern\n",
            " \"C\" { fn f(); }\n",
        ),
        // Unchanged `extern` before added `"C"` ABI
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " extern\n",
            "+\"C\" { fn f(); }\n",
        ),
        // Added `#[` before unchanged `link(...)`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            "+#[\n",
            " link(name = \"foo\")]\n",
        ),
    ];
    for diff in must_detect {
        let pr = extract_pr_v1_offline(diff).expect("pr parse");
        assert!(
            pr.uses_unsafe_ffi,
            "cross-line provenance MUST detect unsafe/FFI in:\n{diff}"
        );
    }

    let must_stay_safe = [
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " unsafe { foo(); }\n",
            "+let safe_var = 42;\n",
        ),
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " unsafe\n",
            " fn old_raw() {}\n",
            "+let safe_var = 42;\n",
        ),
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " extern\n",
            " \"C\" { fn old_c(); }\n",
            "+let safe_var = 42;\n",
        ),
    ];
    for diff in must_stay_safe {
        let pr = extract_pr_v1_offline(diff).expect("pr parse");
        assert!(
            !pr.uses_unsafe_ffi,
            "unchanged context unsafe/extern MUST NOT trigger on benign edit:\n{diff}"
        );
    }
}

#[test]
fn r6_p1_4_deep_nested_block_comments_and_many_raw_delimiters() {
    // 1. Terra R6 exact depth-5 pre-hunk nested block comment repro with quotes + 5 closers
    let depth_five = concat!(
        "diff --git a/src/lib.rs b/src/lib.rs\n",
        "--- a/src/lib.rs\n",
        "+++ b/src/lib.rs\n",
        "@@ -20,2 +20,6 @@\n",
        " comment text with \"quote\n",
        "+more comment text\n",
        "+*/ */ */ */ */\n",
        "+unsafe { core::ptr::read(p); }\n",
        "+let next = \"\n",
    );
    assert!(
        extract_pr_v1_offline(depth_five)
            .expect("depth 5 parse")
            .uses_unsafe_ffi,
        "depth-5 nested pre-hunk block comment MUST be detected"
    );

    // 2. 20 distinct raw-string hash delimiters (> old 16-entry cap), where the 20th closes
    //    the pre-hunk raw string right before an added unsafe block.
    let mut raw_delims = String::from(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -30,2 +30,25 @@\n",
    );
    for hashes in 1..=19 {
        raw_delims.push_str("+inside raw string \"");
        raw_delims.push_str(&"#".repeat(hashes));
        raw_delims.push('\n');
    }
    raw_delims.push_str("+\"");
    raw_delims.push_str(&"#".repeat(20));
    raw_delims.push_str(";\n+unsafe { raw(); }\n+let next = r");
    raw_delims.push_str(&"#".repeat(20));
    raw_delims.push_str("\"\n");
    assert!(
        extract_pr_v1_offline(&raw_delims)
            .expect("20 raw delimiters parse")
            .uses_unsafe_ffi,
        "raw-string candidate #20 MUST NOT be dropped by a 16-entry cap"
    );

    // 3. Over-bound (>512 closers) without unsafe/FFI keywords stays false; with added unsafe fails closed
    let closers = "*/ ".repeat(550);
    let safe_many_closers = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,1 +10,3 @@\n+{closers}\n+let ok = 1;\n"
    );
    assert!(
        !extract_pr_v1_offline(&safe_many_closers)
            .expect("safe over-bound")
            .uses_unsafe_ffi
    );
    let unsafe_many_closers = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,1 +10,3 @@\n+{closers}\n+unsafe {{ raw(); }}\n"
    );
    assert!(
        extract_pr_v1_offline(&unsafe_many_closers)
            .expect("unsafe over-bound")
            .uses_unsafe_ffi
    );
}

#[test]
fn r6_p1_5_toml_quoted_keys_and_escaped_basic_strings_in_cargo_toml_and_lock() {
    let must_detect = [
        // Terra R6 exact repro 1: quoted `"package"` key
        concat!(
            "diff --git a/Cargo.toml b/Cargo.toml\n",
            "--- a/Cargo.toml\n",
            "+++ b/Cargo.toml\n",
            "@@ -10,1 +10,3 @@\n",
            " [dependencies.sys]\n",
            "+\"package\" = \"windows-sys\"\n",
        ),
        // Terra R6 exact repro 2: `\u002d`-escaped basic string in inline table
        concat!(
            "diff --git a/Cargo.toml b/Cargo.toml\n",
            "--- a/Cargo.toml\n",
            "+++ b/Cargo.toml\n",
            "@@ -10,1 +10,2 @@\n",
            " [dependencies]\n",
            "+sys = { package = \"windows\\u002dsys\", version = \"0.59\" }\n",
        ),
        // Quoted escaped key directly naming FFI crate
        concat!(
            "diff --git a/Cargo.toml b/Cargo.toml\n",
            "+++ b/Cargo.toml\n",
            "@@ -10,1 +10,2 @@\n",
            " [dependencies]\n",
            "+\"windows\\u002dsys\" = \"0.59\"\n",
        ),
        // Quoted escaped table header
        concat!(
            "diff --git a/Cargo.toml b/Cargo.toml\n",
            "+++ b/Cargo.toml\n",
            "@@ -10,1 +10,3 @@\n",
            "+[dependencies.\"windows\\u002dsys\"]\n",
            "+version = \"0.59\"\n",
        ),
        // Quoted escaped `package` key inside inline table
        concat!(
            "diff --git a/Cargo.toml b/Cargo.toml\n",
            "+++ b/Cargo.toml\n",
            "@@ -10,1 +10,2 @@\n",
            " [dependencies]\n",
            "+sys = { \"pack\\u0061ge\" = \"windows\\u002dsys\", version = \"0.59\" }\n",
        ),
        // Literal-quoted key and value
        concat!(
            "diff --git a/Cargo.toml b/Cargo.toml\n",
            "+++ b/Cargo.toml\n",
            "@@ -10,1 +10,2 @@\n",
            " [dependencies.sys]\n",
            "+'package' = 'windows-sys'\n",
        ),
        // Multiline basic string package value
        concat!(
            "diff --git a/Cargo.toml b/Cargo.toml\n",
            "+++ b/Cargo.toml\n",
            "@@ -10,1 +10,4 @@\n",
            " [dependencies.sys]\n",
            "+package = \"\"\"\n",
            "+windows\\u002dsys\"\"\"\n",
        ),
        // Cargo.lock quoted key + escaped value
        concat!(
            "diff --git a/Cargo.lock b/Cargo.lock\n",
            "+++ b/Cargo.lock\n",
            "@@ -50,1 +50,4 @@\n",
            "+[[package]]\n",
            "+\"name\" = \"windows\\u002dsys\"\n",
            "+version = \"0.59.0\"\n",
        ),
        // Cargo.lock escaped dependency array entry
        concat!(
            "diff --git a/Cargo.lock b/Cargo.lock\n",
            "+++ b/Cargo.lock\n",
            "@@ -60,1 +60,2 @@\n",
            "+ \"windows\\u002dsys 0.59.0\",\n",
        ),
        // Cargo.lock inline dependencies array with escape
        concat!(
            "diff --git a/Cargo.lock b/Cargo.lock\n",
            "+++ b/Cargo.lock\n",
            "@@ -60,1 +60,2 @@\n",
            "+dependencies = [\"windows\\u002dsys 0.59.0\"]\n",
        ),
    ];
    for diff in must_detect {
        let pr = extract_pr_v1_offline(diff).expect("cargo parse");
        assert!(
            pr.uses_unsafe_ffi,
            "quoted/escaped TOML FFI dependency MUST be detected:\n{diff}"
        );
    }
}

#[test]
fn r6_p2_1_cargo_toml_multiline_strings_and_section_context() {
    // 1. Terra R6 exact repro: `package = "windows-sys"` inside context-opened `description = """`
    let prose_basic_midfile = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -5,3 +5,4 @@\n",
        " description = \"\"\"\n",
        " Example usage:\n",
        "+package = \"windows-sys\"\n",
        " \"\"\"\n",
    );
    assert!(
        !extract_pr_v1_offline(prose_basic_midfile)
            .expect("prose basic parse")
            .uses_unsafe_ffi,
        "added line inside multiline basic string MUST NOT trigger FFI detection"
    );

    // 2. Same inside multiline literal string `'''...'''`
    let prose_literal_midfile = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -5,3 +5,4 @@\n",
        " description = '''\n",
        " Example usage:\n",
        "+package = \"windows-sys\"\n",
        " '''\n",
    );
    assert!(
        !extract_pr_v1_offline(prose_literal_midfile)
            .expect("prose literal parse")
            .uses_unsafe_ffi,
        "added line inside multiline literal string MUST NOT trigger FFI detection"
    );

    // 3. Conservative mid-file hunk: closes an earlier pre-hunk `"""` then adds a real FFI dep
    let close_prehunk_then_dep = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -20,3 +20,5 @@\n",
        " end of earlier package description\n",
        " \"\"\"\n",
        "+[dependencies]\n",
        "+sys = { \"package\" = \"windows\\u002dsys\", version = \"0.59\" }\n",
    );
    assert!(
        extract_pr_v1_offline(close_prehunk_then_dep)
            .expect("close prehunk then dep")
            .uses_unsafe_ffi,
        "real dependency added after closing a pre-hunk multiline string MUST be detected"
    );
}

// ---------- Terra R7 P1-1..P1-5 & P2-1 Regression Tests ----------

#[test]
fn r7_p1_1_untrusted_altered_legacy_and_forged_absent_catalogs_fail_closed() {
    let probe = ZeroSocketProbe::start();
    let live_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"));

    // 1. Altered JSON where `no_egress_reason` was stripped from serialized PlaybookSpec
    let stripped_pbs: Vec<engram_reflex::PlaybookSpec> = serde_json::from_value(json!([{
        "id": "threat-model",
        "description": "Protected description with no_egress_reason stripped",
        "tags": ["security"]
    }]))
    .expect("deserialize stripped playbooks");
    assert!(stripped_pbs.iter().all(|pb| !pb.is_egress_allowed()));
    let r_stripped_pb = route_with_catalogs(
        &live_client,
        "Audit stripped playbooks",
        &stripped_pbs,
        &sample_roles(),
        &RouteOptions::default(),
        Instant::now(),
    )
    .expect("stripped playbooks MUST fail closed offline");
    assert!(r_stripped_pb.offline);
    assert_eq!(r_stripped_pb.backend, RouteBackend::OfflineRust);

    // 2. Legacy serialized RolesCatalog JSON (never had `no_egress_reason`)
    let legacy_roles: RolesCatalog = serde_json::from_value(json!({
        "roles": {
            "researcher": { "edits": false, "pool": [{ "effort": "low" }], "efforts": ["low"] }
        },
        "aliases": {}
    }))
    .expect("deserialize legacy roles");
    assert!(!legacy_roles.is_egress_allowed());
    let r_legacy_roles = route_with_catalogs(
        &live_client,
        "Route with legacy deserialized roles",
        &builtin_playbooks(),
        &legacy_roles,
        &RouteOptions::default(),
        Instant::now(),
    )
    .expect("legacy roles MUST fail closed offline");
    assert!(r_legacy_roles.offline);
    assert_eq!(r_legacy_roles.backend, RouteBackend::OfflineRust);

    // 3. Forged `absent: true` with invalid role data MUST fail `validate()`
    let forged_invalid_roles: RolesCatalog = serde_json::from_value(json!({
        "absent": true,
        "roles": {
            "broken": { "edits": false, "pool": [], "efforts": ["bogus-tier"] }
        },
        "aliases": { "bad-alias": "nonexistent" }
    }))
    .expect("deserialize forged absent invalid roles");
    assert!(!forged_invalid_roles.is_absent());
    assert!(
        forged_invalid_roles.validate().is_err(),
        "forged `absent: true` MUST NOT bypass RolesCatalog::validate"
    );
    assert!(
        route_with_catalogs(
            &live_client,
            "Route with forged invalid roles",
            &builtin_playbooks(),
            &forged_invalid_roles,
            &RouteOptions::default(),
            Instant::now(),
        )
        .is_err()
    );

    // 4. Forged `absent: true` with empty roles MUST also fail `validate()`
    let forged_empty_absent: RolesCatalog =
        serde_json::from_value(json!({ "absent": true })).expect("deserialize forged absent");
    assert!(!forged_empty_absent.is_absent());
    assert!(forged_empty_absent.validate().is_err());

    assert_eq!(
        probe.hits(),
        0,
        "all untrusted/altered/legacy/forged catalogs MUST emit zero sockets"
    );
}

#[test]
fn r7_p1_2_unchanged_extern_abi_retains_provenance_into_added_fn_and_block() {
    let must_detect = [
        // Exact Terra R7 repro: unchanged `extern "C"`, removed `fn old`, added `fn new`
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -10,3 +10,3 @@\n",
            " extern \"C\"\n",
            "-fn old() {}\n",
            "+fn new() {}\n",
        ),
        // Unchanged `extern "C"` followed by comment and added `{ fn raw(); }` block
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -10,2 +10,5 @@\n",
            " extern \"C\"\n",
            " /* foreign block */\n",
            "+{\n",
            "+    fn raw();\n",
            "+}\n",
        ),
        // Unchanged `extern r"system"` followed by added `fn`
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " extern r\"system\"\n",
            "+fn win_entry() {}\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse extern diff")
                .uses_unsafe_ffi,
            "unchanged extern ABI + added fn/block MUST be detected:\n{diff}"
        );
    }

    let unchanged_extern = concat!(
        "diff --git a/src/ffi.rs b/src/ffi.rs\n",
        "--- a/src/ffi.rs\n",
        "+++ b/src/ffi.rs\n",
        "@@ -10,3 +10,4 @@\n",
        " extern \"C\" fn old() {}\n",
        "+let safe_local = 1;\n",
    );
    assert!(
        !extract_pr_v1_offline(unchanged_extern)
            .expect("parse unchanged extern")
            .uses_unsafe_ffi,
        "wholly unchanged `extern \"C\" fn` MUST NOT trigger"
    );
}

#[test]
fn r7_p1_3_prehunk_raw_and_normal_string_close_in_macro_token_tree() {
    // 1. Exact Terra R7 repro: pre-hunk raw string closes on `"#` followed by `+unsafe {}`
    let raw_close_macro = concat!(
        "diff --git a/src/lib.rs b/src/lib.rs\n",
        "--- a/src/lib.rs\n",
        "+++ b/src/lib.rs\n",
        "@@ -10,2 +10,3 @@\n",
        " \"#\n",
        "+unsafe {}\n",
    );
    assert!(
        extract_pr_v1_offline(raw_close_macro)
            .expect("raw close macro")
            .uses_unsafe_ffi,
        "pre-hunk raw string close `\"#` followed by `+unsafe {{}}` MUST be detected"
    );

    // 2. Normal string close in macro token tree followed by `+unsafe {}`
    let normal_close_macro = concat!(
        "diff --git a/src/lib.rs b/src/lib.rs\n",
        "--- a/src/lib.rs\n",
        "+++ b/src/lib.rs\n",
        "@@ -10,2 +10,4 @@\n",
        " \"\n",
        "+unsafe {}\n",
        " )\n",
    );
    assert!(
        extract_pr_v1_offline(normal_close_macro)
            .expect("normal close macro")
            .uses_unsafe_ffi,
        "pre-hunk normal string close followed by `+unsafe {{}}` MUST be detected"
    );

    // 3. Context-opened normal & raw strings enclosing `+unsafe {}` MUST still stay false
    let safe_enclosed = [
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " let s = \"\n",
            "+unsafe {}\n",
            " \";\n",
        ),
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " let r = r#\"\n",
            "+unsafe {}\n",
            " \"#;\n",
        ),
    ];
    for diff in safe_enclosed {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("safe enclosed")
                .uses_unsafe_ffi,
            "context-opened string enclosing `+unsafe {{}}` MUST stay false:\n{diff}"
        );
    }
}

#[test]
fn r7_p1_4_multiline_toml_inline_tables_and_oversized_buffer_fail_closed() {
    // 1. Exact Terra R7 repro A: multiline basic string inside inline table `package = """windows\`
    let inline_multiline = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -1,2 +1,4 @@\n",
        " [dependencies]\n",
        "+sys = { package = \"\"\"windows\\\n",
        "+-sys\"\"\", version = \"0.59\" }\n",
    );
    assert!(
        extract_pr_v1_offline(inline_multiline)
            .expect("inline multiline")
            .uses_unsafe_ffi,
        "inline table multiline `package = \"\"\"windows\\` + `-sys\"\"\"` MUST be detected"
    );

    // 2. Exact Terra R7 repro B: `[dependencies.sys]` with >128 spaces before `-sys`
    let spaces_200 = " ".repeat(200);
    let long_continuation_200 = format!(
        "diff --git a/Cargo.toml b/Cargo.toml\n\
         --- a/Cargo.toml\n\
         +++ b/Cargo.toml\n\
         @@ -1,2 +1,5 @@\n\
         +[dependencies.sys]\n\
         +package = \"\"\"windows\\\n\
         +{spaces_200}-sys\"\"\"\n\
         +version = \"0.59\"\n"
    );
    assert!(
        extract_pr_v1_offline(&long_continuation_200)
            .expect("200-space continuation")
            .uses_unsafe_ffi,
        "multiline continuation with 200 spaces MUST be detected"
    );

    // 3. Oversized continuation exceeding buffer cap (>4096 bytes) MUST fail closed (`true`)
    let spaces_5000 = " ".repeat(5000);
    let huge_continuation = format!(
        "diff --git a/Cargo.toml b/Cargo.toml\n\
         --- a/Cargo.toml\n\
         +++ b/Cargo.toml\n\
         @@ -1,2 +1,5 @@\n\
         +[dependencies.sys]\n\
         +package = \"\"\"windows\\\n\
         +{spaces_5000}-sys\"\"\"\n\
         +version = \"0.59\"\n"
    );
    assert!(
        extract_pr_v1_offline(&huge_continuation)
            .expect("oversized continuation")
            .uses_unsafe_ffi,
        "oversized multiline dependency continuation MUST fail closed"
    );
}

#[test]
fn r7_p1_5_cargo_toml_prehunk_multiline_close_not_skipped_when_default_valid() {
    // Exact Terra R7 repro: context `description = """` closes pre-hunk string, followed by deps
    let prehunk_close_basic = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -10,4 +10,6 @@\n",
        " description = \"\"\"\n",
        "+[dependencies]\n",
        "+windows-sys = \"1\"\n",
    );
    assert!(
        extract_pr_v1_offline(prehunk_close_basic)
            .expect("prehunk close basic")
            .uses_unsafe_ffi,
        "mid-file Cargo.toml hunk closing pre-hunk `\"\"\"` then adding FFI dep MUST be detected"
    );

    // Literal triple-quote equivalent
    let prehunk_close_literal = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -10,4 +10,6 @@\n",
        " description = '''\n",
        "+[dependencies]\n",
        "+windows-sys = \"1\"\n",
    );
    assert!(
        extract_pr_v1_offline(prehunk_close_literal)
            .expect("prehunk close literal")
            .uses_unsafe_ffi,
        "mid-file Cargo.toml hunk closing pre-hunk `'''` then adding FFI dep MUST be detected"
    );
}

#[test]
fn r7_p2_1_http_diagnostics_emit_static_categories_without_numeric_status() {
    let cases = [
        (401, 1, "provider rejected credentials"),
        (403, 1, "provider rejected credentials"),
        (429, 2, "provider rate-limited"),
        (503, 2, "provider server error"),
        (400, 1, "provider request rejected"),
        (418, 1, "provider request rejected"),
    ];
    for (status, expected_reqs, expected_category) in cases {
        let server = MockServer::start(expected_reqs, move |_idx, _path, _body| {
            MockReply::json(
                status,
                json!({"error": {"message": "raw upstream details"}}),
            )
        });
        let client = Client::new(Config::default())
            .expect("client")
            .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
            .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"));

        let res = route_with_catalogs(
            &client,
            "Rename internal variable",
            &builtin_playbooks(),
            &sample_roles(),
            &RouteOptions {
                role: Some("researcher".to_owned()),
                ..RouteOptions::default()
            },
            Instant::now(),
        )
        .expect("route fallback on HTTP error");
        assert!(res.fallback_used);
        let err = res.error.as_deref().unwrap_or("");
        assert!(
            err.contains(expected_category),
            "status {status}: expected static category {expected_category:?}, got {err:?}"
        );
        assert!(
            !err.contains(&status.to_string()),
            "status {status}: numeric HTTP status MUST NOT be interpolated into diagnostic: {err:?}"
        );
        assert!(
            !err.contains("raw upstream details"),
            "status {status}: response body MUST NOT leak: {err:?}"
        );
    }
}

// ---------- Terra R8 P1-1..P1-3 & P2-1 Regression Tests ----------

#[test]
fn r8_p1_1_mutating_verified_playbook_or_roles_invalidates_provenance_zero_sockets() {
    let probe = ZeroSocketProbe::start();
    let root = TempDir::new().expect("tempdir");
    let protected = root.path().join("protected-repo");
    let open = root.path().join("open-repo");
    std::fs::create_dir_all(protected.join(".git")).expect("prot git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(open.join(".git")).expect("open git");

    let prot_pb_dir = protected.join("playbooks");
    std::fs::create_dir_all(&prot_pb_dir).expect("pb dir");
    std::fs::write(
        prot_pb_dir.join("secret-runbook.md"),
        "# Secret Runbook\nConfidential internal mitigation instructions.\n",
    )
    .expect("pb md");

    let open_roles_path = open.join("roles.json");
    std::fs::write(
        &open_roles_path,
        serde_json::to_string(&sample_roles()).expect("roles json"),
    )
    .expect("write open roles");
    let verified_roles = load_roles_catalog(Some(&open_roles_path)).expect("load open roles");
    assert!(verified_roles.is_egress_allowed());

    let live_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"));

    // 1. Exact Terra R8 repro: copy protected playbook's description and tags into a built-in PlaybookSpec
    let protected_pbs = load_playbooks(None, Some(&prot_pb_dir)).expect("load protected playbooks");
    let mut tampered_pbs = builtin_playbooks();
    assert!(tampered_pbs[0].is_egress_allowed());
    tampered_pbs[0].description = protected_pbs[0].description.clone();
    tampered_pbs[0].tags = protected_pbs[0].tags.clone();
    assert!(
        !tampered_pbs[0].is_egress_allowed(),
        "mutating description/tags on a verified built-in playbook MUST invalidate provenance"
    );
    let r_copied = route_with_catalogs(
        &live_client,
        "Run internal mitigation audit",
        &tampered_pbs,
        &verified_roles,
        &RouteOptions::default(),
        Instant::now(),
    )
    .expect("tampered built-in playbook MUST fail closed offline");
    assert!(r_copied.offline);
    assert_eq!(r_copied.backend, RouteBackend::OfflineRust);

    // 2. Mutating id or globs individually MUST also invalidate provenance
    let mut id_tampered = builtin_playbooks();
    id_tampered[0].id = "secret-id".to_owned();
    assert!(!id_tampered[0].is_egress_allowed());

    let mut glob_tampered = builtin_playbooks();
    glob_tampered[0].globs.push("secrets/**".to_owned());
    assert!(!glob_tampered[0].is_egress_allowed());

    // 3. Mutating verified RolesCatalog (roles or aliases) MUST invalidate provenance & dial zero sockets
    let mut roles_tampered = verified_roles.clone();
    roles_tampered
        .aliases
        .insert("secret-alias".to_owned(), "researcher".to_owned());
    assert!(
        !roles_tampered.is_egress_allowed(),
        "mutating aliases on verified RolesCatalog MUST invalidate provenance"
    );
    let r_roles = route_with_catalogs(
        &live_client,
        "Check tampered roles catalog",
        &builtin_playbooks(),
        &roles_tampered,
        &RouteOptions::default(),
        Instant::now(),
    )
    .expect("tampered roles catalog MUST fail closed offline");
    assert!(r_roles.offline);
    assert_eq!(r_roles.backend, RouteBackend::OfflineRust);

    let mut role_entry_tampered = verified_roles;
    role_entry_tampered
        .roles
        .get_mut("researcher")
        .expect("researcher role")
        .edits = true;
    assert!(
        !role_entry_tampered.is_egress_allowed(),
        "mutating role entry fields MUST invalidate provenance"
    );

    assert_eq!(
        probe.hits(),
        0,
        "mutated verified catalogs MUST emit zero sockets"
    );
}

#[test]
fn r8_p1_2_later_opener_with_punctuation_does_not_discard_prehunk_unsafe() {
    let must_detect = [
        // Exact Terra R8 repro: pre-hunk close `";`, added `+unsafe {}`, later opener `let s = ";`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " \";\n",
            "+unsafe {}\n",
            " let s = \";\n",
        ),
        // Later opener inside function call starting with closing punctuation
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " \";\n",
            "+unsafe {}\n",
            " foo(\");\n",
        ),
        // Later opener on next line after value introducer `(`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,4 @@\n",
            " \";\n",
            "+unsafe {}\n",
            " println!(\n",
            "     \";\n",
        ),
        // Pre-hunk raw string close followed by `+unsafe {}` and later raw opener starting with `;`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " \"#;\n",
            "+unsafe {}\n",
            " let r = r#\";\n",
        ),
        // Pre-hunk raw close in macro without later string
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " \"#\n",
            "+unsafe {}\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse unsafe diff")
                .uses_unsafe_ffi,
            "real pre-hunk string close + unsafe MUST NOT be discarded by later opener:\n{diff}"
        );
    }

    let must_stay_safe = [
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " let s = \"\n",
            "+unsafe {}\n",
            " \";\n",
        ),
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " let r = r#\"\n",
            "+unsafe {}\n",
            " \"#;\n",
        ),
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,3 +10,4 @@\n",
            " log(\"\n",
            "+unsafe {}\n",
            " \");\n",
        ),
    ];
    for diff in must_stay_safe {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("parse safe diff")
                .uses_unsafe_ffi,
            "context-opened string enclosing `+unsafe {{}}` MUST stay false:\n{diff}"
        );
    }
}

#[test]
fn r8_p1_3_escaped_and_non_rust_extern_abi_literals_detected() {
    let must_detect = [
        // Exact Terra R8 repro: added `extern "\x43" fn new() {}`
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,1 +1,2 @@\n",
            "+extern \"\\x43\" fn new() {}\n",
        ),
        // Unchanged escaped ABI literal followed by added `fn`
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " extern \"\\x43\"\n",
            "+fn new() {}\n",
        ),
        // Unchanged escaped ABI literal followed by added `{ ... }` foreign block
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -10,2 +10,4 @@\n",
            " extern \"\\x43\"\n",
            "+{\n",
            "+    fn raw_sym();\n",
            "+}\n",
        ),
        // Unicode escape `\u{43}` -> `"C"`
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,1 +1,2 @@\n",
            "+extern \"\\u{43}\" fn new() {}\n",
        ),
        // Unicode escape with underscore separator `\u{00_43}-unwind`
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,1 +1,2 @@\n",
            "+extern \"\\u{00_43}-unwind\" fn new() {}\n",
        ),
        // Line-continued escaped ABI across lines
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -10,2 +10,4 @@\n",
            " extern \"\\\n",
            "    C\"\n",
            "+fn new() {}\n",
        ),
        // Any valid non-"Rust" ABI (e.g. `efiapi`) fails closed as FFI
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,1 +1,2 @@\n",
            "+extern \"efiapi\" fn efi_main() {}\n",
        ),
        // Undecodable escape in ABI literal fails closed as FFI
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,1 +1,2 @@\n",
            "+extern \"\\z\" fn bogus() {}\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse escaped extern diff")
                .uses_unsafe_ffi,
            "escaped or non-Rust extern ABI MUST be detected:\n{diff}"
        );
    }
}

#[test]
fn r8_p1_3_explicit_rust_abi_literals_remain_non_ffi() {
    let must_stay_safe = [
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,1 +1,2 @@\n",
            "+extern \"Rust\" fn ok() {}\n",
        ),
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,1 +1,2 @@\n",
            "+extern \"\\x52ust\" fn ok_escaped() {}\n",
        ),
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,1 +1,3 @@\n",
            "+extern \"R\\\n",
            "+    ust\" fn ok_cont() {}\n",
        ),
    ];
    for diff in must_stay_safe {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("parse Rust ABI diff")
                .uses_unsafe_ffi,
            "explicit Rust ABI MUST stay non-FFI:\n{diff}"
        );
    }
}

#[test]
fn r8_p2_1_cargo_toml_complete_file_context_resolves_multiline_ambiguity() {
    // 1. Complete-file diff with closing `"""` visible: prose inside `description = """` -> false
    let complete_enclosed_with_closer = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -1,4 +1,6 @@\n",
        " [package]\n",
        " name = \"demo\"\n",
        " description = \"\"\"\n",
        "+[dependencies]\n",
        "+windows-sys = \"1\"\n",
        " \"\"\"\n",
    );
    assert!(
        !extract_pr_v1_offline(complete_enclosed_with_closer)
            .expect("complete enclosed with closer")
            .uses_unsafe_ffi,
        "complete-file diff enclosing prose inside `description = \"\"\"...\"\"\"` MUST stay false"
    );

    // 2. Complete-file diff where `description = """` closes after the hunk -> still false
    let complete_enclosed_unclosed = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -1,3 +1,5 @@\n",
        " [package]\n",
        " name = \"demo\"\n",
        " description = \"\"\"\n",
        "+[dependencies]\n",
        "+windows-sys = \"1\"\n",
    );
    assert!(
        !extract_pr_v1_offline(complete_enclosed_unclosed)
            .expect("complete enclosed unclosed")
            .uses_unsafe_ffi,
        "complete-file diff starting at line 1 MUST resolve `description = \"\"\"` as prose"
    );

    // 3. Complete-file diff where `description = """` actually closes an earlier multiline string -> true
    let complete_real_dep_after_close = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -1,5 +1,7 @@\n",
        " [package]\n",
        " name = \"demo\"\n",
        " notes = \"\"\"\n",
        " example:\n",
        " description = \"\"\"\n",
        "+[dependencies]\n",
        "+windows-sys = \"1\"\n",
    );
    assert!(
        extract_pr_v1_offline(complete_real_dep_after_close)
            .expect("complete real dep after close")
            .uses_unsafe_ffi,
        "complete-file diff with real `[dependencies]` after closing `\"\"\"` MUST be true"
    );

    // 4. Mid-file hunk with closing `"""` visible resolves prose deterministically -> false
    let midfile_enclosed_with_closer = concat!(
        "diff --git a/Cargo.toml b/Cargo.toml\n",
        "--- a/Cargo.toml\n",
        "+++ b/Cargo.toml\n",
        "@@ -10,2 +10,4 @@\n",
        " description = \"\"\"\n",
        "+[dependencies]\n",
        "+windows-sys = \"1\"\n",
        " \"\"\"\n",
    );
    assert!(
        !extract_pr_v1_offline(midfile_enclosed_with_closer)
            .expect("midfile enclosed with closer")
            .uses_unsafe_ffi,
        "mid-file hunk with closing `\"\"\"` visible MUST suppress enclosed prose"
    );
}

// ---------- Terra R9 P1-1 & P1-2 Regression Tests ----------

#[test]
fn r9_p1_1_speculative_string_close_followed_by_separator_keeps_unsafe_finding() {
    let must_detect = [
        // Exact Terra R9 P1-1 repro: `let s = "` can close a pre-hunk string, `;` ends it,
        // `unsafe {}` is real code, and `";` opens a later string.
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+; unsafe {}\n",
            " \";\n",
        ),
        // Raw-string equivalent with `;` separator before `unsafe {}`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " let r = r#\"\n",
            "+; unsafe {}\n",
            " \"#;\n",
        ),
        // Comment before `;` separator must still recognize `;` as first real post-string token
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,4 @@\n",
            " let s = \"\n",
            "+// comment\n",
            "+; unsafe {}\n",
            " \";\n",
        ),
        // Other valid post-string delimiters/operators: `)`, `,`, `}`, `=>`
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " log(\"\n",
            "+); unsafe {}\n",
            " \");\n",
        ),
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " log(\"\n",
            "+, unsafe {}\n",
            " \");\n",
        ),
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+} unsafe {}\n",
            " \";\n",
        ),
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+=> unsafe {}\n",
            " \";\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse separator unsafe diff")
                .uses_unsafe_ffi,
            "pre-hunk string close followed by delimiter + unsafe MUST be detected:\n{diff}"
        );
    }
}

#[test]
fn r9_p1_1_enclosed_string_prose_without_separator_stays_safe() {
    let must_stay_safe = [
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+unsafe {}\n",
            " \";\n",
        ),
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " let r = r#\"\n",
            "+unsafe {}\n",
            " \"#;\n",
        ),
    ];
    for diff in must_stay_safe {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("parse enclosed prose diff")
                .uses_unsafe_ffi,
            "enclosed prose without post-string separator MUST stay false:\n{diff}"
        );
    }
}

#[test]
fn r9_p1_2_added_foreign_items_inside_unchanged_extern_blocks_detected() {
    let must_detect = [
        // Exact Terra R9 P1-2 repro: added static inside unchanged escaped `extern "\x43" {`
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,2 +1,3 @@\n",
            " extern \"\\x43\" {\n",
            "+    static ERRNO: i32;\n",
            " }\n",
        ),
        // Added fn inside unchanged escaped `extern "\x43" {`
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,2 +1,3 @@\n",
            " extern \"\\x43\" {\n",
            "+    fn f();\n",
            " }\n",
        ),
        // Added fn inside unchanged raw `extern r#"C"# {`
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,2 +1,3 @@\n",
            " extern r#\"C\"# {\n",
            "+    fn f();\n",
            " }\n",
        ),
        // Interleaved block comments around ABI literal
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,2 +1,3 @@\n",
            " extern /* abi */ \"\\x43\" /* foreign */ {\n",
            "+    static ERRNO: i32;\n",
            " }\n",
        ),
        // Bare `extern {` block with added item
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " extern {\n",
            "+    pub fn bare_ffi();\n",
            " }\n",
        ),
        // Rust 2024 `unsafe extern "C" {` block with added foreign type
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " unsafe extern \"C\" {\n",
            "+    type Opaque;\n",
            " }\n",
        ),
        // Opening `extern` block carried by git unified diff hunk header (`@@ ... @@ extern "C" {`)
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -40,2 +40,3 @@ extern \"C\" {\n",
            "     fn existing();\n",
            "+    static ERRNO: i32;\n",
            " }\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse foreign block diff")
                .uses_unsafe_ffi,
            "added foreign item inside unchanged extern block MUST be detected:\n{diff}"
        );
    }
}

#[test]
fn r9_p1_2_unchanged_extern_block_and_post_block_edits_stay_safe() {
    let must_stay_safe = [
        // Wholly unchanged extern block (no added lines)
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,3 +1,3 @@\n",
            " extern \"C\" {\n",
            "     static ERRNO: i32;\n",
            " }\n",
        ),
        // Safe code added AFTER unchanged extern block closes
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,3 +1,4 @@\n",
            " extern \"C\" {\n",
            "     static ERRNO: i32;\n",
            " }\n",
            "+let safe = 1;\n",
        ),
        // Comment-only addition inside unchanged extern block
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -1,3 +1,4 @@\n",
            " extern \"C\" {\n",
            "+    // documentation note\n",
            "     static ERRNO: i32;\n",
            " }\n",
        ),
    ];
    for diff in must_stay_safe {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("parse safe extern block diff")
                .uses_unsafe_ffi,
            "unchanged extern block or post-block safe edit MUST stay false:\n{diff}"
        );
    }
}

// ---------- Terra R10 P1-1 & P1-2 Regression Tests ----------

#[test]
fn r10_p1_1_post_string_indexing_blocks_ops_and_keywords_keep_unsafe_finding() {
    let must_detect = [
        // Exact Terra R10 P1-1 repro (bare hunk without diff --git header): byte-string indexing
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+[unsafe { 0 }];\n",
            " \";\n",
        ),
        // Same with diff --git header
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+[unsafe { 0 }];\n",
            " \";\n",
        ),
        // Raw byte-string indexing
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let r = br#\"\n",
            "+[unsafe { 0 }];\n",
            " \"#;\n",
        ),
        // Comment before `[unsafe { 0 }];`
        concat!(
            "@@ -10,2 +10,4 @@\n",
            " let s = \"\n",
            "+// index pre-hunk byte string\n",
            "+[unsafe { 0 }];\n",
            " \";\n",
        ),
        // Block body after `if x == "..."`
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+{ unsafe {} }\n",
            " \";\n",
        ),
        // `let-else` continuation after closing string literal
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+else { unsafe {} };\n",
            " \";\n",
        ),
        // Post-string operators (`?`, `-`, `*`, `/`, `%`, `^`)
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+?; unsafe {}\n",
            " \";\n",
        ),
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+- Local(unsafe { 0 });\n",
            " \";\n",
        ),
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+^ Local(unsafe { 0 });\n",
            " \";\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse post-string unsafe diff")
                .uses_unsafe_ffi,
            "valid post-string continuation + unsafe MUST NOT be pruned:\n{diff}"
        );
    }

    let must_stay_safe = [
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+unsafe {}\n",
            " \";\n",
        ),
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+    static ERRNO: i32;\n",
            " \";\n",
        ),
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let r = br#\"\n",
            "+unsafe {}\n",
            " \"#;\n",
        ),
    ];
    for diff in must_stay_safe {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("parse enclosed prose diff")
                .uses_unsafe_ffi,
            "enclosed string prose MUST stay false:\n{diff}"
        );
    }
}

#[test]
fn r10_p1_2_omitted_opener_foreign_block_items_detected() {
    let must_detect = [
        // Exact Terra R10 P1-2 repro (bare hunk without diff --git header)
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    static ERRNO: i32;\n",
            " }\n",
        ),
        // Same with diff --git header
        concat!(
            "diff --git a/src/ffi.rs b/src/ffi.rs\n",
            "--- a/src/ffi.rs\n",
            "+++ b/src/ffi.rs\n",
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    static ERRNO: i32;\n",
            " }\n",
        ),
        // Added mutable foreign static with array type containing `;` inside `[u8; 16]`
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    static mut BUF: [u8; 16];\n",
            " }\n",
        ),
        // Added foreign `fn` and `type` inside omitted-opener extern block
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    fn added_ffi(x: i32) -> i32;\n",
            " }\n",
        ),
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    type Opaque;\n",
            " }\n",
        ),
        // Middle of large extern block (no closing `}` in hunk)
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    fn added_mid();\n",
            "     fn next_existing();\n",
        ),
        // Added parameter to multiline foreign `fn` signature
        concat!(
            "@@ -40,4 +40,5 @@\n",
            "     fn existing(\n",
            "         a: i32,\n",
            "+        b: *const u8,\n",
            "     ) -> i32;\n",
            " }\n",
        ),
        // Added foreign `fn` after multiline pre-hunk `fn` parameter/return/where tails
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "         a: i32,\n",
            "     ) -> i32;\n",
            "+    fn added_after_tail();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     -> i32;\n",
            "+    fn added_after_ret();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     where\n",
            "         'a: 'static;\n",
            "+    fn added_after_where();\n",
            " }\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse omitted-opener foreign diff")
                .uses_unsafe_ffi,
            "omitted-opener foreign declaration MUST be detected:\n{diff}"
        );
    }
}

#[test]
fn r10_p1_2_unambiguous_foreign_decls_comments_and_ffi_attrs_detected() {
    let must_detect = [
        // Added foreign item after pre-hunk block comment close
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     end of doc comment */\n",
            "+    static ERRNO: i32;\n",
            " }\n",
        ),
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     end of doc comment */\n",
            "+    fn added_after_comment();\n",
            " }\n",
        ),
        // Added foreign item before `}` followed by safe Rust function after `}`
        concat!(
            "@@ -40,5 +40,6 @@\n",
            "     fn existing();\n",
            "+    fn added_before_close();\n",
            " }\n",
            " fn safe_after() {\n",
            "     let x = 1;\n",
            " }\n",
        ),
        // Unambiguous foreign-only declarations (pub fn;, safe fn;, C-variadic fn;)
        "@@ -40,0 +41,1 @@\n+    pub(crate) fn c_entry(x: i32) -> i32;\n",
        "@@ -40,0 +41,1 @@\n+    safe fn c_strlen(s: *const u8) -> usize;\n",
        "@@ -40,0 +41,1 @@\n+    fn my_printf(fmt: *const u8, ...) -> i32;\n",
        // FFI linkage attributes
        "@@ -10,1 +10,2 @@\n+#[link_name = \"real_sym\"]\n fn existing();\n",
        "@@ -10,1 +10,2 @@\n+#[no_mangle]\n pub fn exported() {}\n",
        "@@ -10,1 +10,2 @@\n+#[export_name = \"c_api\"]\n pub fn exported() {}\n",
        "@@ -10,1 +10,2 @@\n+#[unsafe(no_mangle)]\n pub fn exported() {}\n",
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse unambiguous foreign diff")
                .uses_unsafe_ffi,
            "unambiguous foreign declaration or FFI attribute MUST be detected:\n{diff}"
        );
    }
}

#[test]
fn r10_p1_2_traits_normal_statics_structs_and_safe_code_stay_safe() {
    let must_stay_safe = [
        // Trait opener visible in hunk body itself proves non-extern context
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -40,3 +40,4 @@\n",
            " trait MyTrait {\n",
            "     fn existing();\n",
            "+    fn added_method();\n",
            " }\n",
        ),
        // Trait without header using `&self` receiver
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing(&self);\n",
            "+    fn added_method(&mut self) -> usize;\n",
            " }\n",
        ),
        // Trait without header using `Self` return type
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing() -> Self;\n",
            "+    fn added_method() -> Self;\n",
            " }\n",
        ),
        // Trait without header using generic type parameter `<T>`
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing<T>(x: T);\n",
            "+    fn added_method<U>(y: U);\n",
            " }\n",
        ),
        // Trait with default method body
        concat!(
            "@@ -40,4 +40,5 @@\n",
            "     fn default_impl() {\n",
            "         let x = 1;\n",
            "     }\n",
            "+    fn other();\n",
            " }\n",
        ),
        // Normal initialized statics (including array type with `;`)
        concat!(
            "@@ -40,2 +40,3 @@\n",
            " static A: i32 = 1;\n",
            "+static B: [u8; 4] = [0; 4];\n",
        ),
        // Normal functions with bodies
        concat!("@@ -40,2 +40,3 @@\n", " fn a() {}\n", "+fn b() {}\n",),
        // Struct and tuple-struct fields with `pub` and `fn()` pointer types
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     pub a: i32,\n",
            "+    pub b: fn(i32) -> i32,\n",
            " }\n",
        ),
        "@@ -40,1 +40,2 @@\n+pub struct Holder(pub fn(i32));\n",
        // `'static` lifetime and `#![forbid(unsafe_code)]`
        "@@ -1,1 +1,2 @@\n+#![forbid(unsafe_code)]\n+pub fn ok(s: &'static str) -> &'static str { s }\n",
        // Comment-only addition inside omitted extern block
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    // documentation note\n",
            " }\n",
        ),
        // Safe code added AFTER closing `}` of omitted extern block
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            " }\n",
            "+let safe = 1;\n",
        ),
        // Signature-only `-U0` edit to a normal function whose `{` lies below the hunk
        concat!(
            "@@ -40,1 +40,1 @@\n",
            "-fn normal(a: i32) -> i32\n",
            "+fn normal(a: i32, b: i32) -> i32\n",
        ),
    ];
    for diff in must_stay_safe {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("parse safe diff")
                .uses_unsafe_ffi,
            "trait / normal static / struct / safe edit MUST stay false:\n{diff}"
        );
    }
}

// ---------- Terra R11 P1-1 & Fail-Closed Ambiguity Policy Regression Tests ----------

#[test]
fn r11_p1_1_macros_in_extern_block_and_nested_extern_under_trait_header_detected() {
    let must_detect = [
        // Exact Terra R11 P1-1a repro: macro invocation inside omitted-opener extern block
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     make_foreign!();\n",
            " }\n",
        ),
        // Path-qualified brace macro (`crate::ffi::make_foreign! { ... }`) alongside added fn
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     crate::ffi::make_foreign! { #[cfg(unix)] fn generated(); }\n",
            " }\n",
        ),
        // Leading-`::` bracket macro (`::ffi::make_foreign![a, b];`) alongside added fn
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     ::ffi::make_foreign![a, b];\n",
            " }\n",
        ),
        // Added macro invocation next to an existing foreign `fn`
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    make_foreign!(extra_sym);\n",
            " }\n",
        ),
        // Exact Terra R11 P1-1b repro: `trait` hunk header MUST NOT suppress speculative
        // foreign-block scanning (a trait default method can legally nest `extern "C" { ... }`).
        concat!(
            "diff --git a/src/lib.rs b/src/lib.rs\n",
            "--- a/src/lib.rs\n",
            "+++ b/src/lib.rs\n",
            "@@ -40,2 +40,3 @@ trait MyTrait {\n",
            "     fn existing();\n",
            "+    fn added();\n",
            " }\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse R11 foreign/macro diff")
                .uses_unsafe_ffi,
            "macro-in-extern and nested-extern-under-trait-header MUST fail closed (true):\n{diff}"
        );
    }
}

#[test]
fn r11_p1_2_fail_closed_ambiguity_policy_and_safe_macro_function_bodies() {
    // Documented fail-closed ambiguity policy on partial mid-file diffs:
    // 1. Byte-string indexing continuation after `"` fails closed (true).
    let ambiguous_string_index = concat!(
        "@@ -10,2 +10,3 @@\n",
        " let s = \"\n",
        "+[unsafe { 0 }];\n",
        " \";\n",
    );
    assert!(
        extract_pr_v1_offline(ambiguous_string_index)
            .expect("ambiguous string index")
            .uses_unsafe_ffi
    );

    // 2. Plain enclosed prose stays false, and unambiguous safe macro/function/trait hunks stay false.
    let unambiguous_safe = [
        concat!(
            "@@ -10,2 +10,3 @@\n",
            " let s = \"\n",
            "+unsafe {}\n",
            " \";\n",
        ),
        // Normal function body containing only macro invocations (no foreign decls)
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     println!(\"hello\");\n",
            "+    println!(\"world\");\n",
            " }\n",
        ),
        // Normal path-qualified function calls (no `!`)
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     foo::bar(1);\n",
            "+    foo::baz(2);\n",
            " }\n",
        ),
        // Unambiguous trait method with `&self`, `async fn`, `const fn`, or `const` item
        concat!(
            "@@ -40,2 +40,3 @@ trait MyTrait {\n",
            "     fn existing(&self);\n",
            "+    fn added(&self);\n",
            " }\n",
        ),
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     const MAX: usize = 1;\n",
            "+    fn other();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     async fn existing();\n",
            "+    fn other();\n",
            " }\n",
        ),
    ];
    for diff in unambiguous_safe {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("parse unambiguous safe diff")
                .uses_unsafe_ffi,
            "unambiguous safe prose / macro function body / trait MUST stay false:\n{diff}"
        );
    }
}

// ---------- Terra R12 P1 Regression Tests (Raw Identifiers `r#ident`) ----------

#[test]
fn r12_p1_raw_identifiers_in_extern_macros_items_and_safe_code() {
    let must_detect = [
        // Exact Terra R12 repro: `r#gen!();` after `+ fn added();`
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     r#gen!();\n",
            " }\n",
        ),
        // `r#gen!();` before `+ fn added();`
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     r#gen!();\n",
            "     fn existing();\n",
            "+    fn added();\n",
            " }\n",
        ),
        // Path-qualified raw-identifier macros (`path::r#gen!();` and `::r#foo::r#gen!();`)
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     path::r#gen!();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     ::r#foo::r#gen!();\n",
            " }\n",
        ),
        // Foreign fn/static/type declarations with raw-identifier names and attributes
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     #[r#allow(dead_code)]\n",
            "     fn existing();\n",
            "+    fn r#type(r#self: i32);\n",
            " }\n",
        ),
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    static r#match: i32;\n",
            " }\n",
        ),
        // Rust 2024 raw lifetime in foreign fn generics
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    fn with_raw_lt<'r#gen>(p: &'r#gen u8);\n",
            " }\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse raw-ident extern diff")
                .uses_unsafe_ffi,
            "raw-identifier macro/item inside omitted-opener extern block MUST be detected:\n{diff}"
        );
    }

    let must_stay_safe = [
        // Raw identifier `r#unsafe` is NOT keyword `unsafe`
        "@@ -10,1 +10,2 @@\n+let r#unsafe = 1;\n",
        "@@ -10,1 +10,2 @@\n+let s = r#unsafe { field: 1 };\n",
        // Raw-identifier macro alone in normal function body (no foreign decls)
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     r#gen!();\n",
            "+    path::r#gen!();\n",
            " }\n",
        ),
    ];
    for diff in must_stay_safe {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("parse safe raw-ident diff")
                .uses_unsafe_ffi,
            "raw identifier `r#unsafe` or standalone macro body MUST stay false:\n{diff}"
        );
    }
}

// ---------- Terra R13 P1 Regression Tests (Unicode Identifiers & Raw Unicode Idents) ----------

#[test]
fn r13_p1_unicode_and_raw_unicode_identifiers_in_extern_blocks_and_safe_code() {
    let must_detect = [
        // Exact Terra R13 repros: `r#café!()`, `ffi::r#café!()`, `r#über!()`, `café!()`, `fn café();`
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     r#café!();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     ffi::r#café!();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     r#über!();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     café!();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    fn café();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    fn r#über<'r#café>(p: &'r#café u8);\n",
            " }\n",
        ),
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    static r#café: i32;\n",
            " }\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse unicode extern diff")
                .uses_unsafe_ffi,
            "Unicode / raw-Unicode identifier in omitted-opener extern block MUST be detected:\n{diff}"
        );
    }

    let must_stay_safe = [
        "@@ -10,1 +10,2 @@\n+let r#café = 1;\n",
        "@@ -10,1 +10,2 @@\n+let café\u{00a0}= 1;\n",
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     r#café!();\n",
            "+    ffi::r#café!();\n",
            " }\n",
        ),
    ];
    for diff in must_stay_safe {
        assert!(
            !extract_pr_v1_offline(diff)
                .expect("parse safe unicode diff")
                .uses_unsafe_ffi,
            "safe Unicode binding / NBSP / standalone macro body MUST stay false:\n{diff}"
        );
    }
}

// ---------- Terra R14 P1 Regression Tests (Rust Pattern_White_Space / Directional Marks) ----------

#[test]
fn r14_p1_rust_pattern_whitespace_directional_marks_and_bom_cannot_evade_detection() {
    let must_detect = [
        // Exact Terra R14 repros: U+200E (LRM) & U+200F (RLM) around `unsafe` / `extern`
        "@@ -10,1 +10,2 @@\n+\u{200E}unsafe { danger(); }\n",
        "@@ -10,1 +10,2 @@\n+\u{200F}unsafe { danger(); }\n",
        "@@ -10,1 +10,2 @@\n+unsafe\u{200E}{ danger(); }\n",
        "@@ -10,1 +10,2 @@\n+extern\u{200E}\"C\"\u{200F}{ fn f(); }\n",
        "@@ -10,1 +10,2 @@\n+extern\u{200E}r\"C\"\u{200F}{ fn f(); }\n",
        "@@ -10,1 +10,2 @@\n+\u{200E}extern \"C\" { fn f(); }\n",
        "@@ -10,1 +10,2 @@\n+\u{200F}extern \"C\" fn raw() {}\n",
        // Other Rust Reference Pattern_White_Space chars: U+0085 (NEL), U+2028 (LS), U+2029 (PS), U+FEFF (BOM)
        "@@ -10,1 +10,2 @@\n+\u{0085}unsafe {}\n",
        "@@ -10,1 +10,2 @@\n+\u{2028}unsafe {}\n",
        "@@ -10,1 +10,2 @@\n+\u{2029}unsafe {}\n",
        "@@ -1,1 +1,2 @@\n+\u{FEFF}unsafe {}\n",
        // Omitted-opener foreign block with directional mark before `static`
        concat!(
            "@@ -40,2 +40,3 @@\n",
            "     fn existing();\n",
            "+    \u{200E}static ERRNO: i32;\n",
            " }\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse pattern-whitespace diff")
                .uses_unsafe_ffi,
            "Rust Pattern_White_Space / directional marks MUST NOT hide unsafe/FFI:\n{diff}"
        );
    }

    // Enclosed prose with U+200E before opening quote still stays safe
    let enclosed_with_lrm = concat!(
        "@@ -10,2 +10,3 @@\n",
        " let s = \u{200E}\"\n",
        "+unsafe {}\n",
        " \";\n",
    );
    assert!(
        !extract_pr_v1_offline(enclosed_with_lrm)
            .expect("parse enclosed prose with lrm")
            .uses_unsafe_ffi
    );
}

// ---------- Terra R15 P1 Regression Tests (UAX #31 Other_ID_Start) ----------

#[test]
fn r15_p1_uax31_other_id_start_identifiers_in_extern_blocks() {
    let must_detect = [
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     \u{2118}!();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     r#\u{2118}!();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     ffi::r#\u{2118}!();\n",
            " }\n",
        ),
        concat!(
            "@@ -40,3 +40,4 @@\n",
            "     fn existing();\n",
            "+    fn added();\n",
            "     \u{212E}!();\n",
            " }\n",
        ),
    ];
    for diff in must_detect {
        assert!(
            extract_pr_v1_offline(diff)
                .expect("parse Other_ID_Start diff")
                .uses_unsafe_ffi,
            "UAX #31 Other_ID_Start macro in omitted-opener extern block MUST be detected:\n{diff}"
        );
    }
}

// ---------- Terra R16 P1 Regression Tests (All Unicode Cf Format Controls Excluded) ----------

#[test]
fn r16_p1_unicode_cf_format_controls_never_fuse_with_unsafe_or_extern() {
    let cf_controls = [
        '\u{061C}', // ARABIC LETTER MARK
        '\u{2060}', // WORD JOINER
        '\u{00AD}', // SOFT HYPHEN
        '\u{180E}', // MONGOLIAN VOWEL SEPARATOR
        '\u{206A}', // INHIBIT SYMMETRIC SWAPPING
    ];
    for cf in cf_controls {
        let unsafe_diff = format!("@@ -10,1 +10,2 @@\n+{cf}unsafe {{ danger(); }}\n");
        assert!(
            extract_pr_v1_offline(&unsafe_diff)
                .expect("parse cf unsafe diff")
                .uses_unsafe_ffi,
            "Unicode Cf U+{:04X} MUST NOT fuse with `unsafe`",
            cf as u32
        );
        let extern_diff = format!("@@ -10,1 +10,2 @@\n+{cf}extern \"C\" {{ fn f(); }}\n");
        assert!(
            extract_pr_v1_offline(&extern_diff)
                .expect("parse cf extern diff")
                .uses_unsafe_ffi,
            "Unicode Cf U+{:04X} MUST NOT fuse with `extern`",
            cf as u32
        );
    }
}

// ---------- Terra R17 P1 Regression Tests (Exact UAX #31 XID_Start / XID_Continue) ----------

#[test]
fn r17_p1_xid_continue_combining_marks_in_omitted_opener_foreign_blocks() {
    let valid_continuations = [
        ('\u{093C}', "DEVANAGARI SIGN NUKTA (exact R17 repro)"),
        ('\u{0301}', "COMBINING ACUTE ACCENT"),
        ('\u{09BE}', "BENGALI VOWEL SIGN AA"),
        ('\u{00B7}', "MIDDLE DOT (Other_ID_Continue)"),
        ('\u{30FB}', "KATAKANA MIDDLE DOT (Other_ID_Continue)"),
        ('\u{200C}', "ZERO WIDTH NON-JOINER (rustc XID_Continue)"),
        ('\u{200D}', "ZERO WIDTH JOINER (rustc XID_Continue)"),
    ];
    for (ch, label) in valid_continuations {
        let diff = format!(
            "@@ -40,3 +40,4 @@\n     fn existing();\n+    fn added();\n     a{ch}!();\n }}\n"
        );
        assert!(
            extract_pr_v1_offline(&diff)
                .expect("parse XID_Continue foreign block diff")
                .uses_unsafe_ffi,
            "valid XID_Continue U+{:04X} ({label}) MUST NOT break omitted-opener foreign block detection",
            ch as u32
        );
    }
}

#[test]
fn r17_p1_non_xid_and_cf_controls_rejected_precisely() {
    // Non-XID scalars U+309B (not XID_Start) and U+00B2 (not XID_Continue) MUST NOT fuse with
    // `unsafe` or `extern`, and non-joiner Cf controls MUST NOT fuse as prefixes or suffixes.
    for prefix in [
        '\u{309B}', '\u{309C}', '\u{00B2}', '\u{061C}', '\u{2060}', '\u{00AD}', '\u{180E}',
        '\u{206A}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{FEFF}',
    ] {
        let unsafe_diff = format!("@@ -10,1 +10,2 @@\n+{prefix}unsafe {{ danger(); }}\n");
        assert!(
            extract_pr_v1_offline(&unsafe_diff)
                .expect("parse prefix unsafe diff")
                .uses_unsafe_ffi,
            "non-XID_Start U+{:04X} MUST NOT fuse as prefix onto `unsafe`",
            prefix as u32
        );
        let extern_diff = format!("@@ -10,1 +10,2 @@\n+{prefix}extern \"C\" {{ fn f(); }}\n");
        assert!(
            extract_pr_v1_offline(&extern_diff)
                .expect("parse prefix extern diff")
                .uses_unsafe_ffi,
            "non-XID_Start U+{:04X} MUST NOT fuse as prefix onto `extern`",
            prefix as u32
        );
    }
    for non_continue in [
        '\u{00B2}', '\u{309B}', '\u{309C}', '\u{061C}', '\u{2060}', '\u{00AD}', '\u{180E}',
        '\u{206A}',
    ] {
        // Because `non_continue` is NOT XID_Continue, `a{ch}unsafe` MUST split at `{ch}` and
        // still detect the following `unsafe { danger(); }` block.
        let split_diff =
            format!("@@ -10,1 +10,2 @@\n+let x = a{non_continue}unsafe {{ danger(); }};\n");
        assert!(
            extract_pr_v1_offline(&split_diff)
                .expect("parse non-XID_Continue split diff")
                .uses_unsafe_ffi,
            "non-XID_Continue U+{:04X} MUST NOT bridge `a` and `unsafe` into one identifier",
            non_continue as u32
        );
    }
    // Non-XID scalars U+309B (not XID_Start) and U+00B2 (not XID_Continue) are rejected as
    // identifiers in omitted-opener foreign blocks (matching `rustc`).
    for bad_macro in ["\u{309B}!();", "a\u{00B2}!();"] {
        let diff = format!(
            "@@ -40,3 +40,4 @@\n     fn existing();\n+    fn added();\n     {bad_macro}\n }}\n"
        );
        assert!(
            !extract_pr_v1_offline(&diff)
                .expect("parse non-XID macro diff")
                .uses_unsafe_ffi,
            "non-XID macro `{bad_macro}` MUST NOT be treated as a valid Rust identifier"
        );
    }
}

#[test]
fn r17_p1_valid_unicode_idents_preserved_and_safe_bindings_stay_clean() {
    for ident in [
        "\u{2118}",
        "r#\u{2118}",
        "ffi::r#\u{2118}",
        "\u{212E}",
        "café",
        "r#café",
    ] {
        let diff = format!(
            "@@ -40,3 +40,4 @@\n     fn existing();\n+    fn added();\n     {ident}!();\n }}\n"
        );
        assert!(
            extract_pr_v1_offline(&diff)
                .expect("parse valid unicode foreign block diff")
                .uses_unsafe_ffi,
            "valid Rust identifier `{ident}` in omitted-opener foreign block MUST detect"
        );
    }
    for safe_line in [
        "let café = 1;",
        "let a\u{093C} = 1;",
        "let \u{2118} = 1;",
        "let \u{212E} = 1;",
    ] {
        let diff = format!("@@ -10,1 +10,2 @@\n fn safe() {{\n+    {safe_line}\n }}\n");
        assert!(
            !extract_pr_v1_offline(&diff)
                .expect("parse safe unicode binding diff")
                .uses_unsafe_ffi,
            "safe Unicode binding `{safe_line}` MUST stay uses_unsafe_ffi=false"
        );
    }
}
