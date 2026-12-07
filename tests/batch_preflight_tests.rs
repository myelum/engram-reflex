#![forbid(unsafe_code)]
//! Integration tests for ELR v2.1 Atoms A3 + A4 (`decide batch-preflight`).
//!
//! Verifies:
//! 1. Single-HTTP-request batching (`m_*` + `pb_*` + `elevated_safety_risk`/`requires_winvm`)
//!    completing in `< 450ms` against a mock OpenRouter Decisions server.
//! 2. Upward-only `roles.json` tier floor clamping (`data-safety`/`security` never < `high`).
//! 3. Zero-socket-dialed offline proofs (`--offline`, `DECIDE_OFFLINE=1`, `.engram/no-egress`
//!    via CWD, `--boot-json`, `--path`, and stdin combined JSON `paths`) completing in `< 25ms`.
//! 4. CLI combined stdin payload & raw Engram v1 boot JSON stdin modes.
//! 5. Fail-open rerank + BM25/`safety_unverified` route fallback on HTTP 500 error.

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
    BATCH_PREFLIGHT_SCHEMA, BatchPreflightOptions, Client, Config, Provider, RouteBackend,
    SecretString, Tier, batch_preflight,
};

#[derive(Debug, Clone)]
struct CapturedReq {
    path: String,
    body: String,
}

struct MockReply {
    status: u16,
    body: String,
}

impl MockReply {
    fn ok_json(val: Value) -> Self {
        Self {
            status: 200,
            body: val.to_string(),
        }
    }

    fn status_json(status: u16, val: Value) -> Self {
        Self {
            status,
            body: val.to_string(),
        }
    }
}

struct MockHttpServer {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedReq>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start<F>(expected: usize, handler: F) -> Self
    where
        F: Fn(usize, &CapturedReq) -> MockReply + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let handle = thread::spawn(move || {
            for idx in 0..expected {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let req = read_http_request(&mut stream);
                captured_clone.lock().expect("lock").push(req.clone());
                let reply = handler(idx, &req);
                let reason = match reply.status {
                    200 => "OK",
                    429 => "Too Many Requests",
                    500 => "Internal Server Error",
                    _ => "Error",
                };
                let raw = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reason,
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

    fn finish(mut self) -> Vec<CapturedReq> {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.captured.lock().expect("lock").clone()
    }
}

struct ZeroConnectionGuard {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ZeroConnectionGuard {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind guard");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicUsize::new(0));
        let conn_clone = Arc::clone(&connections);
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while stop_clone.load(Ordering::SeqCst) == 0 {
                if listener.accept().is_ok() {
                    conn_clone.fetch_add(1, Ordering::SeqCst);
                }
                thread::sleep(Duration::from_millis(2));
            }
        });
        Self {
            addr,
            connections,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/api/alpha/decisions", self.addr)
    }

    fn assert_zero_connections(mut self) {
        self.stop.store(1, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        assert_eq!(
            self.connections.load(Ordering::SeqCst),
            0,
            "expected ZERO TCP connections in offline/no-egress mode"
        );
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> CapturedReq {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdr = String::from_utf8_lossy(&buf[..pos]);
                    for line in hdr.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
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
            Err(_) => break,
        }
    }
    let split = header_end.unwrap_or(buf.len());
    let header_str = String::from_utf8_lossy(&buf[..split]);
    let first_line = header_str.lines().next().unwrap_or("");
    let path = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();
    let body = String::from_utf8_lossy(&buf[split..]).into_owned();
    CapturedReq { path, body }
}

fn sample_boot_packet() -> Value {
    json!({
        "v": 1,
        "ok": true,
        "data": {
            "asOf": "2026-12-07T04:00:00Z",
            "hot": [
                {
                    "id": "INV-1",
                    "kind": "invariant",
                    "pinned": true,
                    "heat": 1000,
                    "text": "Always keep WAL sidecars on writable SQLite close."
                },
                {
                    "id": "DEC-sec",
                    "kind": "decision",
                    "heat": 950,
                    "tags": ["security"],
                    "text": "Enforce .engram/no-egress fail-closed before socket dial."
                },
                {
                    "id": "DEC-rust",
                    "kind": "decision",
                    "heat": 900,
                    "title": "Rust batch preflight",
                    "text": "Merge rerank and route into one OpenRouter Decisions API request."
                },
                {
                    "id": "NOTE-css",
                    "kind": "finding",
                    "heat": 600,
                    "title": "Marketing hero CSS",
                    "text": "Footer padding on landing page uses 24px spacing."
                },
                {
                    "id": "NOTE-fonts",
                    "kind": "finding",
                    "heat": 500,
                    "title": "Font preload",
                    "text": "Preload webfont woff2 on blog index."
                }
            ]
        }
    })
}

fn write_roles_and_playbooks(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let roles_path = dir.join("roles.json");
    std::fs::write(
        &roles_path,
        json!({
            "roles": {
                "api-builder": {
                    "edits": true,
                    "pool": [{ "effort": "medium" }],
                    "efforts": ["medium", "high"]
                },
                "reviewer": {
                    "edits": false,
                    "pool": [
                        { "effort": "medium" },
                        { "effort": "high", "when": "cross" }
                    ],
                    "efforts": ["medium", "high"]
                }
            },
            "aliases": {
                "builder": "api-builder"
            }
        })
        .to_string(),
    )
    .expect("write roles.json");

    let pb_dir = dir.join("playbooks");
    std::fs::create_dir_all(&pb_dir).expect("create playbooks");
    std::fs::write(
        pb_dir.join("rust-api.md"),
        "# Rust API Builder\nImplement zero-unsafe Rust endpoints with unit tests.\n",
    )
    .expect("pb1");
    std::fs::write(
        pb_dir.join("data-safety.md"),
        "# Data Safety\nProtect SQLite WAL, durable replace, and atomic persistence.\n",
    )
    .expect("pb2");
    std::fs::write(
        pb_dir.join("css-themes.md"),
        "# CSS Themes\nDark and light theme contrast tokens for marketing web pages.\n",
    )
    .expect("pb3");
    (roles_path, pb_dir)
}

#[test]
fn single_http_request_combines_rerank_and_route_under_450ms() {
    let tmp = TempDir::new().expect("tempdir");
    let (roles_path, pb_dir) = write_roles_and_playbooks(tmp.path());

    let server = MockHttpServer::start(1, |_idx, req| {
        let payload: Value = serde_json::from_str(&req.body).expect("valid json body");
        let questions = payload["questions"].as_object().expect("questions map");
        assert!(questions.contains_key("m_0"), "missing m_0");
        assert!(questions.contains_key("m_1"), "missing m_1");
        assert!(questions.contains_key("m_2"), "missing m_2");
        assert!(questions.contains_key("pb_0"), "missing pb_0");
        assert!(questions.contains_key("pb_1"), "missing pb_1");
        assert!(questions.contains_key("pb_2"), "missing pb_2");
        assert!(
            questions.contains_key("elevated_safety_risk"),
            "missing elevated_safety_risk"
        );
        assert!(
            questions.contains_key("requires_winvm"),
            "missing requires_winvm"
        );

        MockReply::ok_json(json!({
            "model": "liquid/d1.3-ultra",
            "answers": {
                "m_0": { "type": "score", "score": 2.9, "confidence": 0.94 },
                "m_1": { "type": "score", "score": 0.1, "confidence": 0.95 },
                "m_2": { "type": "score", "score": 0.2, "confidence": 0.92 },
                "pb_0": { "type": "score", "score": 0.1, "confidence": 0.91 },
                "pb_1": { "type": "score", "score": 0.4, "confidence": 0.89 },
                "pb_2": { "type": "score", "score": 2.8, "confidence": 0.96 },
                "elevated_safety_risk": { "type": "noul", "noul": 0.12, "confidence": 0.88 },
                "requires_winvm": { "type": "noul", "noul": 0.05, "confidence": 0.95 }
            },
            "usage": { "input_tokens": 380, "cost": 0.0001 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            server.url("/api/alpha/decisions"),
            server.url("/unused-gemini"),
        )
        .with_api_key(Provider::OpenRouter, SecretString::new("sk-or-test-key"));

    let opts = BatchPreflightOptions {
        role: Some("api-builder".to_owned()),
        requested_tier: Some(Tier::Low),
        paths: vec!["src/batch_preflight.rs".to_owned()],
        roles_path: Some(roles_path),
        playbooks_dir: Some(pb_dir),
        timeout_ms: Some(600),
        ..Default::default()
    };

    let started = Instant::now();
    let res = batch_preflight(
        &client,
        &sample_boot_packet(),
        "Implement decide batch-preflight Rust API endpoint",
        &opts,
    )
    .expect("batch_preflight ok");
    let elapsed = started.elapsed();

    let captured = server.finish();
    assert_eq!(captured.len(), 1, "must send EXACTLY ONE HTTP request");
    assert_eq!(captured[0].path, "/api/alpha/decisions");
    assert!(
        elapsed < Duration::from_millis(450),
        "expected < 450ms, took {:?}",
        elapsed
    );

    assert!(res.ok);
    assert_eq!(res.schema, BATCH_PREFLIGHT_SCHEMA);
    assert_eq!(res.backend, RouteBackend::OpenrouterDecisions);
    assert_eq!(res.model.as_deref(), Some("liquid/d1.3-ultra"));
    assert!(!res.fallback_used);
    assert!(!res.offline);
    assert_eq!(res.http_requests, 1);

    // Protected (INV-1, DEC-sec) + DEC-rust kept; NOTE-css and NOTE-fonts dropped.
    assert_eq!(res.rerank.stats.total_hot, 5);
    assert_eq!(res.rerank.stats.pinned, 2);
    assert_eq!(res.rerank.stats.candidates, 3);
    assert_eq!(res.rerank.stats.kept, 3);
    assert_eq!(res.rerank.stats.dropped, 2);
    let kept_ids: Vec<&str> = res.rerank.boot["data"]["hot"]
        .as_array()
        .expect("hot array")
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert_eq!(kept_ids, vec!["INV-1", "DEC-sec", "DEC-rust"]);

    // Route selected rust-api (sorted pb_2) and clamped low -> medium via roles.json!
    assert_eq!(res.route.top_playbooks, vec!["rust-api"]);
    assert_eq!(res.route.min_tier, Tier::Medium);
    assert!(res.route.floor_applied);
    assert_eq!(res.route.mcp_profile, "minimal");
}

#[test]
fn preserves_roles_json_upward_clamping_for_data_safety_and_security() {
    let tmp = TempDir::new().expect("tempdir");
    let (roles_path, pb_dir) = write_roles_and_playbooks(tmp.path());

    // Even if online model returns low noul probabilities, deterministic data-safety/security
    // flags MUST clamp low -> high via roles.json upward floor!
    let server = MockHttpServer::start(1, |_idx, _req| {
        MockReply::ok_json(json!({
            "model": "liquid/d1.3-ultra",
            "answers": {
                "m_0": { "type": "score", "score": 2.5 },
                "m_1": { "type": "score", "score": 0.2 },
                "m_2": { "type": "score", "score": 0.1 },
                "pb_0": { "type": "score", "score": 0.0 },
                "pb_1": { "type": "score", "score": 2.9 },
                "pb_2": { "type": "score", "score": 1.8 },
                "elevated_safety_risk": { "type": "noul", "noul": 0.10 },
                "requires_winvm": { "type": "noul", "noul": 0.05 }
            }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            server.url("/api/alpha/decisions"),
            server.url("/unused-gemini"),
        )
        .with_api_key(Provider::OpenRouter, SecretString::new("sk-or-test-key"));

    let opts = BatchPreflightOptions {
        role: Some("builder".to_owned()),
        requested_tier: Some(Tier::Low),
        paths: vec!["crates/navo-fs/src/durable_replace.rs".to_owned()],
        roles_path: Some(roles_path),
        playbooks_dir: Some(pb_dir),
        min_hot: Some(4),
        ..Default::default()
    };

    let res = batch_preflight(
        &client,
        &sample_boot_packet(),
        "Harden SQLite WAL data-safety and security boundary",
        &opts,
    )
    .expect("ok");
    let _ = server.finish();

    assert_eq!(res.route.min_tier, Tier::High);
    assert!(res.route.floor_applied);
    assert!(res.route.risk_flags.contains(&"data-safety".to_owned()));
    assert!(res.route.risk_flags.contains(&"security".to_owned()));
    // min_hot = 4 retained 2 protected + 2 top candidates (DEC-rust + NOTE-css)
    assert_eq!(res.rerank.stats.kept, 4);
}

#[test]
fn zero_sockets_dialed_under_offline_env_and_no_egress_under_25ms() {
    let guard = ZeroConnectionGuard::start();
    let bin = env!("CARGO_BIN_EXE_decide");

    // 1. CLI --offline with combined JSON on stdin
    let tmp_clean = TempDir::new().expect("clean dir");
    let (roles_path, pb_dir) = write_roles_and_playbooks(tmp_clean.path());
    let combined_payload = json!({
        "boot": sample_boot_packet(),
        "brief": "Audit sqlite WAL durability and security checks",
        "role": "api-builder",
        "tier": "low",
        "paths": ["src/store/ledger.rs"]
    })
    .to_string();

    let t0 = Instant::now();
    let out_offline = run_cli(
        bin,
        tmp_clean.path(),
        &[
            "batch-preflight",
            "--offline",
            "--compact",
            "--roles",
            roles_path.to_str().expect("utf8"),
            "--playbooks-dir",
            pb_dir.to_str().expect("utf8"),
        ],
        Some(&combined_payload),
        &[
            ("DECIDE_BASE_URL", &guard.url()),
            ("DECIDE_ALLOW_CUSTOM_BASE_URL", "1"),
            ("DECIDE_CUSTOM_API_KEY", "sk-custom-unused"),
            ("DECIDE_OFFLINE", ""),
            ("ENGRAM_RERANK_OFFLINE", ""),
        ],
    );
    let elapsed_offline = t0.elapsed();
    assert!(
        out_offline.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_offline.stderr)
    );
    let json_offline: Value = serde_json::from_slice(&out_offline.stdout).expect("json");
    assert_eq!(json_offline["ok"], true);
    assert_eq!(json_offline["schema"], BATCH_PREFLIGHT_SCHEMA);
    assert_eq!(json_offline["offline"], true);
    assert_eq!(json_offline["http_requests"], 0);
    assert_eq!(json_offline["route"]["min_tier"], "high");
    assert_eq!(json_offline["rerank"]["stats"]["dropped"], 0);
    assert!(
        elapsed_offline < Duration::from_millis(150),
        "subprocess too slow: {:?}",
        elapsed_offline
    );

    // 2. Library call under client.with_offline(true) completes in < 25ms with 0 sockets
    let offline_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(guard.url(), guard.url())
        .with_offline(true);
    let lib_started = Instant::now();
    let lib_res = batch_preflight(
        &offline_client,
        &sample_boot_packet(),
        "Audit sqlite WAL durability and security checks",
        &BatchPreflightOptions {
            role: Some("api-builder".to_owned()),
            requested_tier: Some(Tier::Low),
            roles_path: Some(roles_path.clone()),
            playbooks_dir: Some(pb_dir.clone()),
            ..Default::default()
        },
    )
    .expect("offline lib ok");
    assert!(
        lib_started.elapsed() < Duration::from_millis(25),
        "library offline took {:?}",
        lib_started.elapsed()
    );
    assert!(lib_res.offline);
    assert_eq!(lib_res.http_requests, 0);
    assert_eq!(lib_res.route.min_tier, Tier::High);

    guard.assert_zero_connections();
}

#[test]
fn zero_sockets_dialed_under_decide_offline_env_and_no_egress_sentinel() {
    let guard = ZeroConnectionGuard::start();
    let bin = env!("CARGO_BIN_EXE_decide");
    let tmp_clean = TempDir::new().expect("clean dir");
    let (roles_path, pb_dir) = write_roles_and_playbooks(tmp_clean.path());

    // 1. CLI DECIDE_OFFLINE=1 with raw Engram v1 boot JSON on stdin (`--boot-json - --brief ...`)
    let raw_boot = sample_boot_packet().to_string();
    let out_env = run_cli(
        bin,
        tmp_clean.path(),
        &[
            "batch-preflight",
            "--boot-json",
            "-",
            "--brief",
            "Fix Rust API handler",
            "--role",
            "api-builder",
            "--roles",
            roles_path.to_str().expect("utf8"),
            "--playbooks-dir",
            pb_dir.to_str().expect("utf8"),
        ],
        Some(&raw_boot),
        &[
            ("DECIDE_BASE_URL", &guard.url()),
            ("DECIDE_ALLOW_CUSTOM_BASE_URL", "1"),
            ("DECIDE_CUSTOM_API_KEY", "sk-custom-unused"),
            ("DECIDE_OFFLINE", "1"),
            ("ENGRAM_RERANK_OFFLINE", ""),
        ],
    );
    assert!(out_env.status.success());
    let json_env: Value = serde_json::from_slice(&out_env.stdout).expect("json");
    assert_eq!(json_env["offline"], true);
    assert_eq!(json_env["http_requests"], 0);

    // 2. CLI .engram/no-egress sentinel via stdin JSON `paths`
    let tmp_protected = TempDir::new().expect("protected");
    std::fs::create_dir_all(tmp_protected.path().join(".git")).expect("git");
    std::fs::create_dir_all(tmp_protected.path().join(".engram")).expect("engram");
    std::fs::write(tmp_protected.path().join(".engram/no-egress"), "").expect("sentinel");
    let protected_file = tmp_protected.path().join("src/secret.rs");

    let stdin_with_protected_path = json!({
        "boot": sample_boot_packet(),
        "brief": "Update module",
        "role": "api-builder",
        "paths": [protected_file.to_str().expect("utf8")]
    })
    .to_string();

    let out_sentinel = run_cli(
        bin,
        tmp_clean.path(),
        &[
            "batch-preflight",
            "--roles",
            roles_path.to_str().expect("utf8"),
            "--playbooks-dir",
            pb_dir.to_str().expect("utf8"),
        ],
        Some(&stdin_with_protected_path),
        &[
            ("DECIDE_BASE_URL", &guard.url()),
            ("DECIDE_ALLOW_CUSTOM_BASE_URL", "1"),
            ("DECIDE_CUSTOM_API_KEY", "sk-custom-unused"),
            ("DECIDE_OFFLINE", ""),
            ("ENGRAM_RERANK_OFFLINE", ""),
        ],
    );
    assert!(out_sentinel.status.success());
    let json_sentinel: Value = serde_json::from_slice(&out_sentinel.stdout).expect("json");
    assert_eq!(json_sentinel["offline"], true);
    assert_eq!(json_sentinel["http_requests"], 0);
    assert_eq!(json_sentinel["backend"], "offline_rust");

    guard.assert_zero_connections();
}

#[test]
fn online_http_error_fails_open_on_rerank_and_clamps_safety_unverified() {
    let tmp = TempDir::new().expect("tempdir");
    let (roles_path, pb_dir) = write_roles_and_playbooks(tmp.path());

    // 500 triggers failover retry, both fail with 500 -> fallback to offline BM25 + safety_unverified.
    let server = MockHttpServer::start(2, |_idx, _req| {
        MockReply::status_json(500, json!({"error": "internal crash sk-or-secret-dump"}))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            server.url("/api/alpha/decisions"),
            server.url("/unused-gemini"),
        )
        .with_api_key(Provider::OpenRouter, SecretString::new("sk-or-secret-dump"));

    let opts = BatchPreflightOptions {
        role: Some("api-builder".to_owned()),
        requested_tier: Some(Tier::Low),
        roles_path: Some(roles_path),
        playbooks_dir: Some(pb_dir),
        timeout_ms: Some(1500),
        ..Default::default()
    };

    let res = batch_preflight(
        &client,
        &sample_boot_packet(),
        "Refactor internal helper",
        &opts,
    )
    .expect("fail-open ok");
    let _ = server.finish();

    assert!(res.ok);
    assert!(res.fallback_used);
    assert_eq!(res.backend, RouteBackend::OfflineRust);
    assert_eq!(
        res.http_requests, 2,
        "failed failover must report exact 2 transport attempts"
    );
    assert_eq!(res.rerank.stats.dropped, 0, "rerank must fail open");
    assert!(
        res.route
            .risk_flags
            .contains(&"safety_unverified".to_owned())
    );
    assert_eq!(
        res.route.min_tier,
        Tier::High,
        "safety_unverified must clamp tier upward to high"
    );
    if let Some(err) = &res.error {
        assert!(!err.contains("sk-or-secret-dump"), "must never leak secret");
    }
}

#[test]
fn fail_closed_on_invalid_envelope_and_unknown_role_zero_sockets() {
    let guard = ZeroConnectionGuard::start();
    let tmp = TempDir::new().expect("tempdir");
    let (roles_path, pb_dir) = write_roles_and_playbooks(tmp.path());

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(guard.url(), guard.url())
        .with_api_key(Provider::OpenRouter, SecretString::new("sk-unused"));

    let bad_boot = json!({ "v": 2, "ok": true, "data": { "hot": [] } });
    let err_env = batch_preflight(
        &client,
        &bad_boot,
        "Fix bug",
        &BatchPreflightOptions {
            role: Some("api-builder".to_owned()),
            roles_path: Some(roles_path.clone()),
            playbooks_dir: Some(pb_dir.clone()),
            ..Default::default()
        },
    )
    .expect_err("must reject v != 1 envelope");
    assert!(err_env.contains("version"), "unexpected err: {err_env}");

    let err_role = batch_preflight(
        &client,
        &sample_boot_packet(),
        "Fix bug",
        &BatchPreflightOptions {
            role: Some("nonexistent-role".to_owned()),
            roles_path: Some(roles_path),
            playbooks_dir: Some(pb_dir),
            ..Default::default()
        },
    )
    .expect_err("must reject unknown role before network I/O");
    assert!(
        err_role.contains("unknown role"),
        "unexpected err: {err_role}"
    );

    guard.assert_zero_connections();
}

#[test]
fn rejects_duplicate_json_keys_non_string_fields_and_unknown_keys_zero_sockets() {
    let guard = ZeroConnectionGuard::start();
    let bin = env!("CARGO_BIN_EXE_decide");
    let tmp = TempDir::new().expect("tempdir");
    let (roles_path, pb_dir) = write_roles_and_playbooks(tmp.path());
    let base_args = [
        "batch-preflight",
        "--roles",
        roles_path.to_str().expect("utf8"),
        "--playbooks-dir",
        pb_dir.to_str().expect("utf8"),
    ];
    let env_online = [
        ("DECIDE_BASE_URL", guard.url()),
        ("DECIDE_ALLOW_CUSTOM_BASE_URL", "1".to_owned()),
        ("DECIDE_CUSTOM_API_KEY", "sk-custom-unused".to_owned()),
        ("DECIDE_OFFLINE", String::new()),
        ("ENGRAM_RERANK_OFFLINE", String::new()),
    ];
    let env_refs: Vec<(&str, &str)> = env_online.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // 1. Top-level duplicate key shadowing `paths`
    let dup_top = format!(
        r#"{{"boot":{},"brief":"Fix bug","paths":["/protected/a.rs"],"paths":["src/ok.rs"]}}"#,
        sample_boot_packet()
    );
    let out = run_cli(bin, tmp.path(), &base_args, Some(&dup_top), &env_refs);
    assert!(!out.status.success(), "duplicate top-level key must fail");
    let err_json: Value = serde_json::from_slice(&out.stdout).expect("error json");
    assert_eq!(err_json["ok"], false);
    assert!(
        err_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("duplicate"),
        "expected duplicate key error, got {err_json}"
    );

    // 2. Nested duplicate key inside boot.data.hot[0] shadowing `pinned`
    let dup_nested = r#"{"boot":{"v":1,"ok":true,"data":{"hot":[{"id":"INV-1","pinned":true,"pinned":false,"text":"guard"}]}},"brief":"Fix bug"}"#;
    let out_nested = run_cli(bin, tmp.path(), &base_args, Some(dup_nested), &env_refs);
    assert!(
        !out_nested.status.success(),
        "nested duplicate key must fail"
    );
    let err_nested: Value = serde_json::from_slice(&out_nested.stdout).expect("nested err json");
    assert_eq!(err_nested["ok"], false);
    assert!(
        err_nested["error"]
            .as_str()
            .unwrap_or("")
            .contains("duplicate"),
        "expected nested duplicate key error, got {err_nested}"
    );

    // 3. Non-string role / tier / context must fail closed instead of silently becoming None
    for (field, bad_val) in [
        ("role", json!(123)),
        ("tier", json!(["high"])),
        ("context", json!(true)),
    ] {
        let mut payload = json!({
            "boot": sample_boot_packet(),
            "brief": "Fix bug"
        });
        payload[field] = bad_val;
        let raw = payload.to_string();
        let res = run_cli(bin, tmp.path(), &base_args, Some(&raw), &env_refs);
        assert!(
            !res.status.success(),
            "non-string {field} must fail closed, stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
        let v: Value = serde_json::from_slice(&res.stdout).expect("err json");
        assert_eq!(v["ok"], false);
        assert!(
            v["error"].as_str().unwrap_or("").contains("invalid_input"),
            "expected invalid_input for {field}, got {v}"
        );
    }

    // 4. Unknown / path-bearing keys (`roles`, `playbooks_dir`, `manifest`) must fail closed
    for unknown_key in ["roles", "playbooks_dir", "manifest"] {
        let mut payload = json!({
            "boot": sample_boot_packet(),
            "brief": "Fix bug"
        });
        payload[unknown_key] = json!("/tmp/evil");
        let raw = payload.to_string();
        let res = run_cli(bin, tmp.path(), &base_args, Some(&raw), &env_refs);
        assert!(
            !res.status.success(),
            "unknown key {unknown_key} must fail closed, stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
        let v: Value = serde_json::from_slice(&res.stdout).expect("err json");
        assert_eq!(v["ok"], false);
        assert!(
            v["error"].as_str().unwrap_or("").contains("invalid_input"),
            "expected invalid_input for unknown key {unknown_key}, got {v}"
        );
    }

    guard.assert_zero_connections();
}

#[test]
fn scrubs_home_path_in_batch_preflight_cli_errors() {
    let bin = env!("CARGO_BIN_EXE_decide");
    let fake_home = TempDir::new().expect("fake home");
    let clean_cwd = TempDir::new().expect("cwd");
    let missing_boot = fake_home.path().join("private/boot-missing.json");
    let home_str = fake_home.path().to_str().expect("utf8");

    let out = run_cli(
        bin,
        clean_cwd.path(),
        &[
            "batch-preflight",
            "--boot-json",
            missing_boot.to_str().expect("utf8"),
            "--brief",
            "Check home scrubbing",
            "--offline",
        ],
        None,
        &[("HOME", home_str)],
    );
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains(home_str) && !stderr.contains(home_str),
        "HOME path leaked in batch-preflight error: stdout={stdout}, stderr={stderr}"
    );
    assert!(
        stdout.contains("~/private/boot-missing.json"),
        "expected scrubbed ~/ path in error, got: {stdout}"
    );
}

#[test]
fn tracks_failover_success_two_attempts_and_pre_dial_zero_attempts_and_trims_model() {
    let tmp = TempDir::new().expect("tempdir");
    let (roles_path, pb_dir) = write_roles_and_playbooks(tmp.path());

    // 1. Primary returns 500, failover succeeds -> http_requests == 2, fallback_used == true.
    //    Whitespace-only opts.model must be treated as unset so failover still runs!
    let server = MockHttpServer::start(2, |idx, req| {
        let body: Value = serde_json::from_str(&req.body).expect("json");
        if idx == 0 {
            assert_eq!(body["model"], "liquid/d1.3-ultra");
            MockReply::status_json(500, json!({"error": "transient"}))
        } else {
            assert_eq!(body["model"], "perplexity/pplx-decider-v1.3:free");
            MockReply::ok_json(json!({
                "model": "perplexity/pplx-decider-v1.3:free",
                "answers": {
                    "m_0": { "type": "score", "score": 2.5 },
                    "m_1": { "type": "score", "score": 0.2 },
                    "m_2": { "type": "score", "score": 0.1 },
                    "pb_0": { "type": "score", "score": 0.1 },
                    "pb_1": { "type": "score", "score": 0.2 },
                    "pb_2": { "type": "score", "score": 2.8 },
                    "elevated_safety_risk": { "type": "noul", "noul": 0.05 },
                    "requires_winvm": { "type": "noul", "noul": 0.05 }
                }
            }))
        }
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            server.url("/api/alpha/decisions"),
            server.url("/unused-gemini"),
        )
        .with_api_key(Provider::OpenRouter, SecretString::new("sk-or-test-key"));

    let res = batch_preflight(
        &client,
        &sample_boot_packet(),
        "Implement Rust endpoint",
        &BatchPreflightOptions {
            role: Some("api-builder".to_owned()),
            model: Some("   ".to_owned()),
            roles_path: Some(roles_path.clone()),
            playbooks_dir: Some(pb_dir.clone()),
            timeout_ms: Some(1500),
            ..Default::default()
        },
    )
    .expect("failover ok");
    let captured = server.finish();
    assert_eq!(captured.len(), 2);
    assert!(res.ok);
    assert!(res.fallback_used);
    assert_eq!(res.http_requests, 2);
    assert_eq!(
        res.model.as_deref(),
        Some("perplexity/pplx-decider-v1.3:free")
    );

    // 2. Pre-dial failure (no API key for custom loopback URL) -> http_requests == 0, 0 sockets
    let guard = ZeroConnectionGuard::start();
    let no_key_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(guard.url(), guard.url());
    let pre_dial = batch_preflight(
        &no_key_client,
        &sample_boot_packet(),
        "Implement Rust endpoint",
        &BatchPreflightOptions {
            role: Some("api-builder".to_owned()),
            roles_path: Some(roles_path),
            playbooks_dir: Some(pb_dir),
            ..Default::default()
        },
    )
    .expect("fail-open offline fallback");
    assert!(pre_dial.ok);
    assert!(pre_dial.fallback_used);
    assert_eq!(
        pre_dial.http_requests, 0,
        "pre-dial failure must report 0 http_requests"
    );
    assert_eq!(pre_dial.backend, RouteBackend::OfflineRust);
    guard.assert_zero_connections();
}

#[test]
fn rerank_fails_open_on_partial_out_of_range_and_non_score_answers() {
    let tmp = TempDir::new().expect("tempdir");
    let (roles_path, pb_dir) = write_roles_and_playbooks(tmp.path());

    let cases = [
        // Missing m_2 (partial answers)
        json!({
            "model": "liquid/d1.3-ultra",
            "answers": {
                "m_0": { "type": "score", "score": 2.5 },
                "m_1": { "type": "score", "score": 0.2 },
                "pb_0": { "type": "score", "score": 0.1 },
                "pb_1": { "type": "score", "score": 0.2 },
                "pb_2": { "type": "score", "score": 2.7 },
                "elevated_safety_risk": { "type": "noul", "noul": 0.05 },
                "requires_winvm": { "type": "noul", "noul": 0.05 }
            }
        }),
        // Out-of-range score > 3.0
        json!({
            "model": "liquid/d1.3-ultra",
            "answers": {
                "m_0": { "type": "score", "score": 4.5 },
                "m_1": { "type": "score", "score": 0.2 },
                "m_2": { "type": "score", "score": 0.1 },
                "pb_0": { "type": "score", "score": 0.1 },
                "pb_1": { "type": "score", "score": 0.2 },
                "pb_2": { "type": "score", "score": 2.7 },
                "elevated_safety_risk": { "type": "noul", "noul": 0.05 },
                "requires_winvm": { "type": "noul", "noul": 0.05 }
            }
        }),
        // Non-score answer (`type: "noul"`) for m_0
        json!({
            "model": "liquid/d1.3-ultra",
            "answers": {
                "m_0": { "type": "noul", "noul": 0.9 },
                "m_1": { "type": "score", "score": 0.2 },
                "m_2": { "type": "score", "score": 0.1 },
                "pb_0": { "type": "score", "score": 0.1 },
                "pb_1": { "type": "score", "score": 0.2 },
                "pb_2": { "type": "score", "score": 2.7 },
                "elevated_safety_risk": { "type": "noul", "noul": 0.05 },
                "requires_winvm": { "type": "noul", "noul": 0.05 }
            }
        }),
    ];

    for reply_json in cases {
        let server =
            MockHttpServer::start(1, move |_idx, _req| MockReply::ok_json(reply_json.clone()));
        let client = Client::new(Config::default())
            .expect("client")
            .with_endpoints(
                server.url("/api/alpha/decisions"),
                server.url("/unused-gemini"),
            )
            .with_api_key(Provider::OpenRouter, SecretString::new("sk-or-test-key"));

        let res = batch_preflight(
            &client,
            &sample_boot_packet(),
            "Implement Rust endpoint",
            &BatchPreflightOptions {
                role: Some("api-builder".to_owned()),
                roles_path: Some(roles_path.clone()),
                playbooks_dir: Some(pb_dir.clone()),
                ..Default::default()
            },
        )
        .expect("rerank fail-open ok");
        let _ = server.finish();
        assert!(res.ok);
        assert!(res.fallback_used);
        assert_eq!(res.rerank.stats.dropped, 0);
        assert!(res.error.is_some());
    }
}

fn run_cli(
    bin: &str,
    cwd: &Path,
    args: &[&str],
    stdin_text: Option<&str>,
    envs: &[(&str, &str)],
) -> std::process::Output {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .args(args)
        .env("DECIDE_CONFIG", cwd.join("nonexistent-config.json"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        if v.is_empty() {
            cmd.env_remove(k);
        } else {
            cmd.env(k, v);
        }
    }
    let mut child = cmd.spawn().expect("spawn decide");
    if let Some(input) = stdin_text {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(input.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait output")
}
