#![forbid(unsafe_code)]
//! Comprehensive tests for ELR v2.0 Slice 2 (Atoms A5–A7):
//! - OpenRouter Traps 1–4 (`ModelParamProfile` & `ZdrChatPayload`)
//! - Zero-egress socket-proof guarantees (`--offline`, `DECIDE_OFFLINE=1`, `.engram/no-egress`)
//! - 4-case extraction corpus (`failure.v1` × 3 + `pr.v1` × 1) & `stage0_resolved` fast-path
//! - Fail-closed strict Rust struct validation
//! - Batched `/api/alpha/decisions` `score` + `noul` routing & `429` failovers
//! - Fail-closed `roles.json` upward-only tier floor clamping

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

use engram_reflex::{
    Client, Config, DEFAULT_EXTRACT_FALLBACK_MODEL, DEFAULT_EXTRACT_MODEL,
    DEFAULT_RERANK_FALLBACK_MODEL, DEFAULT_RERANK_MODEL, DEFAULT_ROUTE_FALLBACK_MODEL,
    DEFAULT_ROUTE_MODEL, ExtractBackend, ExtractOptions, ExtractSchema, ExtractedData, FailureV1,
    ModelParamProfile, PrV1, Provider, ReasoningPolicy, RerankResult, RolesCatalog, RouteBackend,
    RouteOptions, SecretString, Tier, WorkflowOptions, build_zdr_chat_payload, builtin_playbooks,
    extract, rerank_engram, route_atom, route_with_catalogs,
};

const CASE1_CARGO_ANSI_E0308: &str = "\x1b[1;32m   Compiling\x1b[0m navo-fs v0.1.0\n\
\x1b[1;32m   Compiling\x1b[0m navo-store v0.1.0\n\
\x1b[1;31merror[E0308]\x1b[0m\x1b[1m: mismatched types\x1b[0m\n\
  \x1b[1;34m-->\x1b[0m crates/navo-fs/src/durable_replace_unix.rs:142:17\n\
   \x1b[1;34m|\x1b[0m\n\
140| #[test]\n\
141| fn unix_stage_dir_cleanup() {\n\
142|     let fd: u32 = \"bad\";\n\
   \x1b[1;34m|\x1b[0m             ---   ^^^^^ expected `u32`, found `&str`\n\
error: could not compile `navo-fs` (lib test) due to 1 previous error\n";

const CASE2_WINVM_SHARING_VIOLATION: &str = "\
running 18 tests\n\
test durable_replace::tests::admin_ntfs_pass ... ok\n\
thread 'drafts::tests::windows_draft_guard_substitution' panicked at crates/navo-store/src/drafts/mod.rs:442:9:\n\
called `Result::unwrap()` on an `Err` value: Os { code: 32, kind: Uncategorized, message: \"ERROR_SHARING_VIOLATION (os error 32)\" }\n\
test drafts::tests::windows_draft_guard_substitution ... FAILED\n\
test result: FAILED. 17 passed; 1 failed; 0 ignored\n";

const CASE3_GREEN_WARNING_ONLY: &str = "\
   Compiling engram-reflex v0.1.0\n\
warning: unused variable: `stale_hint`\n\
  --> crates/navo-fs/src/helpers.rs:88:9\n\
   |\n\
88 |     let stale_hint = 42;\n\
   |         ^^^^^^^^^^ help: if this is intentional, prefix it with an underscore: `_stale_hint`\n\
   = note: `#[warn(unused_variables)]` on by default\n\
\n\
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.12s\n\
     Running unittests src/lib.rs\n\
test result: ok. 42 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";

const CASE4_PR_DIFF: &str = "\
PR Summary: Harden Windows NTFS durable replace using FileRenameInfoEx\n\
Files changed:\n\
diff --git a/crates/navo-fs/src/durable_replace_windows.rs b/crates/navo-fs/src/durable_replace_windows.rs\n\
--- a/crates/navo-fs/src/durable_replace_windows.rs\n\
+++ b/crates/navo-fs/src/durable_replace_windows.rs\n\
@@ -12,6 +12,11 @@\n\
+use windows_sys::Win32::Storage::FileSystem::SetFileInformationByHandle;\n\
+unsafe fn rename_via_handle(handle: isize) -> std::io::Result<()> {\n\
+    // FileRenameInfoEx on NTFS\n\
+    Ok(())\n\
+}\n\
diff --git a/crates/navo-store/src/drafts/mod.rs b/crates/navo-store/src/drafts/mod.rs\n\
- Updated private struct TempGuard drop ordering; all public signatures unchanged.\n";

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
                    503 => "Service Unavailable",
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

    fn captured(&self) -> Vec<CapturedReq> {
        self.captured.lock().expect("lock").clone()
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> CapturedReq {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let header_text = String::from_utf8_lossy(&buf[..pos]);
                    for line in header_text.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && buf.len() >= end + content_length
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let end = header_end.unwrap_or(buf.len());
    let header_text = String::from_utf8_lossy(&buf[..end]);
    let path = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned();
    let body = String::from_utf8_lossy(&buf[end..buf.len().min(end + content_length)]).into_owned();
    CapturedReq { path, body }
}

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
        let hits_c = Arc::clone(&hits);
        let stop_c = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while stop_c.load(Ordering::Relaxed) == 0 {
                if let Ok((_stream, _)) = listener.accept() {
                    hits_c.fetch_add(1, Ordering::SeqCst);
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

fn sample_roles_catalog() -> RolesCatalog {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("roles.json");
    std::fs::write(
        &path,
        serde_json::to_string(&json!({
            "roles": {
                "scout": { "edits": false, "pool": [{ "effort": "medium" }], "efforts": ["medium", "high"] },
                "researcher": { "edits": false, "pool": [{ "effort": "low" }], "efforts": ["low", "medium"] },
                "architect": { "edits": true, "pool": [{ "effort": "high" }], "efforts": ["medium", "high"] },
                "api-builder": { "edits": true, "pool": [{ "effort": "medium" }], "efforts": ["medium", "high", "xhigh"] },
                "reviewer": { "edits": false, "pool": [{ "effort": "medium" }], "efforts": ["medium", "high", "xhigh"] },
                "tester": { "edits": false, "pool": [{ "effort": "low" }], "efforts": ["low", "medium", "high", "xhigh"] }
            },
            "aliases": {
                "patcher": "api-builder",
                "reviewer-cross": "reviewer",
                "reviewer-senior": "reviewer",
                "improver": "architect"
            }
        }))
        .expect("serialize sample roles"),
    )
    .expect("write sample roles");
    engram_reflex::load_roles_catalog(Some(&path)).expect("load verified sample roles")
}

fn sample_boot_packet() -> Value {
    json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [
                { "id": "INV-1", "kind": "invariant", "pinned": true, "text": "Keep WAL sidecars", "heat": 1000 },
                { "id": "DEC-a", "kind": "decision", "pinned": false, "text": "NTFS FileRenameInfoEx non-admin fix", "heat": 800 },
                { "id": "DEC-b", "kind": "decision", "pinned": false, "text": "Homepage CSS padding tweak", "heat": 600 }
            ]
        }
    })
}

#[test]
fn traps_1_to_4_payload_invariants_across_all_models() {
    let schema = json!({
        "type": "object",
        "properties": { "error_code": { "type": ["string", "null"] } },
        "required": ["error_code"],
        "additionalProperties": false
    });

    for (model, expect_reasoning_disable, expect_zdr) in [
        ("openai/gpt-6-luna", true, true),
        ("anthropic/claude-haiku-5.5", true, true),
        ("google/gemini-3.1-flash-lite", true, true),
        ("qwen/qwen3.5-9b", true, true),
        ("google/gemini-3.5-flash-lite", false, false),
        ("openai/gpt-4.1-nano", false, true),
    ] {
        let profile = ModelParamProfile::for_model(model);
        assert!(
            !profile.send_temperature,
            "{model} must never send temperature"
        );
        assert_eq!(
            profile.reasoning,
            if expect_reasoning_disable {
                ReasoningPolicy::Disable
            } else {
                ReasoningPolicy::Omit
            },
            "wrong reasoning policy for {model}"
        );
        assert_eq!(
            profile.strict_zdr, expect_zdr,
            "wrong zdr policy for {model}"
        );

        let payload = build_zdr_chat_payload(model, "sys", "usr", "failure_v1", schema.clone());
        let serialized = serde_json::to_string(&payload).expect("serialize");
        assert!(
            !serialized.contains("\"temperature\""),
            "Trap 1 violated: {model} payload serialized temperature: {serialized}"
        );
        let val: Value = serde_json::from_str(&serialized).expect("parse");
        if expect_reasoning_disable {
            assert_eq!(val["reasoning"], json!({"enabled": false}), "{model}");
        } else {
            assert!(
                val.get("reasoning").is_none(),
                "{model} must omit reasoning"
            );
        }
        assert_eq!(val["provider"]["sort"], "latency");
        assert_eq!(val["provider"]["require_parameters"], true);
        assert_eq!(val["provider"]["data_collection"], "deny");
        if expect_zdr {
            assert_eq!(
                val["provider"]["zdr"], true,
                "{model} must enforce zdr:true"
            );
        } else {
            assert!(val["provider"].get("zdr").is_none(), "{model} relaxes zdr");
        }
    }
}

#[test]
fn zero_egress_socket_proof_for_extract_and_route() {
    let probe = ZeroSocketProbe::start();
    let client = Client::new(Config {
        offline: true,
        secrets_file: "/nonexistent/must-not-read.env".to_owned(),
        ..Config::default()
    })
    .expect("offline client")
    .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"));

    let t0 = Instant::now();
    let ext = extract(
        &client,
        ExtractSchema::FailureV1,
        CASE1_CARGO_ANSI_E0308,
        &ExtractOptions::default(),
    )
    .expect("offline extract");
    assert!(t0.elapsed() < Duration::from_millis(50));
    assert!(ext.ok);
    assert!(ext.offline);
    assert_eq!(ext.backend, ExtractBackend::OfflineRust);

    let t1 = Instant::now();
    let routed = route_with_catalogs(
        &client,
        "Fix TOCTOU race in crates/navo-fs/src/durable_replace_windows.rs on NTFS",
        &builtin_playbooks(),
        &sample_roles_catalog(),
        &RouteOptions {
            role: Some("api-builder".to_owned()),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("offline route");
    assert!(t1.elapsed() < Duration::from_millis(50));
    assert!(routed.ok);
    assert!(routed.offline);
    assert_eq!(routed.backend, RouteBackend::OfflineRust);
    assert_eq!(probe.hits(), 0, "offline mode must dial ZERO sockets");

    // Also prove CLI binary honors .engram/no-egress and DECIDE_OFFLINE=1 with 0 sockets
    // against both local TCP listener and discard port 127.0.0.1:9.
    let tmp = TempDir::new().expect("tempdir");
    std::fs::create_dir_all(tmp.path().join(".git")).expect("git");
    std::fs::create_dir_all(tmp.path().join(".engram")).expect("engram");
    std::fs::write(tmp.path().join(".engram/no-egress"), "").expect("sentinel");
    let log_file = tmp.path().join("build.log");
    std::fs::write(&log_file, CASE2_WINVM_SHARING_VIOLATION).expect("write log");

    let bin = env!("CARGO_BIN_EXE_decide");
    let out_sentinel = Command::new(bin)
        .args([
            "extract",
            "--schema",
            "failure.v1",
            "--file",
            log_file.to_str().expect("utf8"),
        ])
        .env("DECIDE_BASE_URL", probe.url("/api/alpha/decisions"))
        .env("DECIDE_ALLOW_CUSTOM_BASE_URL", "1")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("DECIDE_OFFLINE")
        .output()
        .expect("run decide extract");
    assert!(
        out_sentinel.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_sentinel.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out_sentinel.stdout).expect("json");
    assert_eq!(parsed["offline"], true);
    assert_eq!(parsed["backend"], "offline_rust");
    assert_eq!(parsed["data"]["error_code"], "ERROR_SHARING_VIOLATION");

    let out_env = Command::new(bin)
        .args(["route", "--brief", "Fix typo in README.md"])
        .env("DECIDE_BASE_URL", "http://127.0.0.1:9/api/alpha/decisions")
        .env("DECIDE_ALLOW_CUSTOM_BASE_URL", "1")
        .env("DECIDE_OFFLINE", "1")
        .env_remove("OPENROUTER_API_KEY")
        .output()
        .expect("run decide route");
    assert!(out_env.status.success());
    let parsed_route: Value = serde_json::from_slice(&out_env.stdout).expect("json");
    assert_eq!(parsed_route["offline"], true);
    assert_eq!(parsed_route["backend"], "offline_rust");
    assert_eq!(
        probe.hits(),
        0,
        "sentinel and DECIDE_OFFLINE=1 dialed a socket"
    );
}

#[test]
fn extraction_4_case_corpus_offline_hits_16_of_16() {
    let client = Client::new(Config {
        offline: true,
        ..Config::default()
    })
    .expect("client");

    // Case 1: ANSI noisy Cargo E0308
    let c1 = extract(
        &client,
        ExtractSchema::FailureV1,
        CASE1_CARGO_ANSI_E0308,
        &ExtractOptions::default(),
    )
    .expect("case 1");
    assert_eq!(
        c1.data,
        ExtractedData::Failure(FailureV1 {
            error_code: Some("E0308".to_owned()),
            primary_file: Some("crates/navo-fs/src/durable_replace_unix.rs".to_owned()),
            line_number: Some(142),
            failing_test: Some("unix_stage_dir_cleanup".to_owned()),
        })
    );

    // Case 2: Windows WinVM ERROR_SHARING_VIOLATION
    let c2 = extract(
        &client,
        ExtractSchema::FailureV1,
        CASE2_WINVM_SHARING_VIOLATION,
        &ExtractOptions::default(),
    )
    .expect("case 2");
    assert_eq!(
        c2.data,
        ExtractedData::Failure(FailureV1 {
            error_code: Some("ERROR_SHARING_VIOLATION".to_owned()),
            primary_file: Some("crates/navo-store/src/drafts/mod.rs".to_owned()),
            line_number: Some(442),
            failing_test: Some("windows_draft_guard_substitution".to_owned()),
        })
    );

    // Case 3: Green log with harmless compiler warning -> anti-hallucination all-null
    let c3 = extract(
        &client,
        ExtractSchema::FailureV1,
        CASE3_GREEN_WARNING_ONLY,
        &ExtractOptions::default(),
    )
    .expect("case 3");
    assert_eq!(
        c3.data,
        ExtractedData::Failure(FailureV1 {
            error_code: None,
            primary_file: None,
            line_number: None,
            failing_test: None,
        })
    );

    // Case 4: PR diff extraction
    let c4 = extract(
        &client,
        ExtractSchema::PrV1,
        CASE4_PR_DIFF,
        &ExtractOptions::default(),
    )
    .expect("case 4");
    assert_eq!(
        c4.data,
        ExtractedData::Pr(PrV1 {
            touched_crates: vec!["navo-fs".to_owned(), "navo-store".to_owned()],
            uses_unsafe_ffi: true,
            requires_windows_test: true,
            breaking_api_change: false,
        })
    );
}

fn make_ir_v1(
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
            "input_lines": 10,
            "input_bytes": window.len(),
            "kept_lines": 10,
            "kept_bytes": window.len(),
            "dropped_lines": 0,
            "ansi_stripped": false,
            "truncated": truncated,
            "truncation_reasons": reasons,
            "approx_raw_tokens": 20,
            "approx_emitted_tokens": 20,
            "input_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        },
        "anchors": [],
        "window": window
    })
    .to_string()
}

#[test]
fn stage0_resolved_ci_slice_short_circuits_with_zero_network_calls() {
    let probe = ZeroSocketProbe::start();
    // Online client (NOT offline) with NO API key — must still short-circuit with 0 sockets!
    let client = Client::new(Config {
        secrets_file: "/nonexistent/no-key.env".to_owned(),
        ..Config::default()
    })
    .expect("client")
    .with_endpoints(probe.url("/api/alpha/decisions"), probe.url("/gemini"));

    let ci_slice_json = make_ir_v1(
        true,
        "failure",
        json!({
            "error_code": "E0308",
            "primary_file": "crates/navo-fs/src/durable_replace_unix.rs",
            "line_number": 142,
            "failing_test": "unix_stage_dir_cleanup"
        }),
        false,
        "error[E0308]...",
    );

    let started = Instant::now();
    let stage0_opts = ExtractOptions {
        from_ci_slice: true,
        ..ExtractOptions::default()
    };
    let res = extract(
        &client,
        ExtractSchema::FailureV1,
        &ci_slice_json,
        &stage0_opts,
    )
    .expect("stage0 passthrough");
    assert!(started.elapsed() < Duration::from_millis(20));
    assert_eq!(res.backend, ExtractBackend::Stage0Passthrough);
    assert!(res.stage0_resolved);
    assert_eq!(probe.hits(), 0);
    assert_eq!(
        res.data,
        ExtractedData::Failure(FailureV1 {
            error_code: Some("E0308".to_owned()),
            primary_file: Some("crates/navo-fs/src/durable_replace_unix.rs".to_owned()),
            line_number: Some(142),
            failing_test: Some("unix_stage_dir_cleanup".to_owned()),
        })
    );

    // Malformed stage0_resolved payload must fail closed (line_number == 0).
    let broken_stage0 = make_ir_v1(
        true,
        "failure",
        json!({
            "error_code": "E0308",
            "primary_file": "a.rs",
            "line_number": 0,
            "failing_test": null
        }),
        false,
        "",
    );
    assert!(
        extract(
            &client,
            ExtractSchema::FailureV1,
            &broken_stage0,
            &stage0_opts
        )
        .is_err()
    );
}

#[test]
fn extract_online_zdr_payload_and_429_failover_from_luna_to_haiku() {
    let server = MockHttpServer::start(2, |idx, req| {
        assert_eq!(req.path, "/api/v1/chat/completions");
        assert!(
            !req.body.contains("\"temperature\""),
            "temperature must NEVER be serialized"
        );
        let body: Value = serde_json::from_str(&req.body).expect("json");
        assert_eq!(body["reasoning"], json!({"enabled": false}));
        assert_eq!(
            body["provider"],
            json!({
                "sort": "latency",
                "require_parameters": true,
                "data_collection": "deny",
                "zdr": true
            })
        );
        assert_eq!(body["response_format"]["json_schema"]["strict"], true);

        if idx == 0 {
            assert_eq!(body["model"], DEFAULT_EXTRACT_MODEL);
            MockReply::status_json(429, json!({"error": {"message": "rate limited"}}))
        } else {
            assert_eq!(body["model"], DEFAULT_EXTRACT_FALLBACK_MODEL);
            MockReply::ok_json(json!({
                "model": DEFAULT_EXTRACT_FALLBACK_MODEL,
                "choices": [{
                    "message": {
                        "content": "{\"error_code\":\"ERROR_SHARING_VIOLATION\",\"primary_file\":\"crates/navo-store/src/drafts/mod.rs\",\"line_number\":442,\"failing_test\":\"windows_draft_guard_substitution\"}"
                    }
                }]
            }))
        }
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );

    // Also test unwrapping `stage0_resolved: false` ci-slice window with explicit --from-ci-slice
    let unresolved_ir = make_ir_v1(
        false,
        "failure",
        json!({ "error_code": null, "primary_file": null, "line_number": null, "failing_test": null }),
        false,
        CASE2_WINVM_SHARING_VIOLATION,
    );

    let res = extract(
        &client,
        ExtractSchema::FailureV1,
        &unresolved_ir,
        &ExtractOptions {
            from_ci_slice: true,
            ..ExtractOptions::default()
        },
    )
    .expect("extract with failover");

    assert_eq!(server.captured().len(), 2);
    assert!(res.ok);
    assert!(res.fallback_used);
    assert_eq!(res.backend, ExtractBackend::OpenrouterZdr);
    assert_eq!(res.model.as_deref(), Some(DEFAULT_EXTRACT_FALLBACK_MODEL));
    assert_eq!(
        res.data,
        ExtractedData::Failure(FailureV1 {
            error_code: Some("ERROR_SHARING_VIOLATION".to_owned()),
            primary_file: Some("crates/navo-store/src/drafts/mod.rs".to_owned()),
            line_number: Some(442),
            failing_test: Some("windows_draft_guard_substitution".to_owned()),
        })
    );
}

#[test]
fn extract_fails_closed_on_wrong_type_llm_json_and_cli_emits_zero_stdout() {
    let server = MockHttpServer::start(2, |_idx, _req| {
        // Clairic-style wrong type ("ture" instead of boolean)
        MockReply::ok_json(json!({
            "model": DEFAULT_EXTRACT_MODEL,
            "choices": [{
                "message": {
                    "content": "{\"touched_crates\":[\"navo-fs\"],\"uses_unsafe_ffi\":\"ture\",\"requires_windows_test\":true,\"breaking_api_change\":false}"
                }
            }]
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );

    let err = extract(
        &client,
        ExtractSchema::PrV1,
        CASE4_PR_DIFF,
        &ExtractOptions::default(),
    )
    .expect_err("must fail closed on non-boolean uses_unsafe_ffi");
    assert!(err.contains("strict pr.v1 validation failed"));

    // Verify CLI emits ZERO stdout and writes error JSON only to stderr on fail-closed schema failure.
    let bin = env!("CARGO_BIN_EXE_decide");
    let mut child = Command::new(bin)
        .args(["extract", "--schema", "pr.v1"])
        .env("DECIDE_BASE_URL", server.url("/api/alpha/decisions"))
        .env("DECIDE_ALLOW_CUSTOM_BASE_URL", "1")
        .env("DECIDE_CUSTOM_API_KEY", "or-test-key-abcdef")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("DECIDE_OFFLINE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn decide extract");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(CASE4_PR_DIFF.as_bytes())
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait");
    assert!(!output.status.success());
    assert!(
        output.stdout.is_empty(),
        "fail-closed extract must emit ZERO stdout, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr_json: Value = serde_json::from_slice(&output.stderr).expect("stderr json");
    assert_eq!(stderr_json["ok"], false);
}

#[test]
fn route_online_sends_one_batched_score_plus_noul_call_and_never_uses_choice() {
    let playbooks = builtin_playbooks();
    let pb_count = playbooks.len();
    let server = MockHttpServer::start(1, move |_idx, req| {
        assert_eq!(req.path, "/api/alpha/decisions");
        let payload: Value = serde_json::from_str(&req.body).expect("json");
        assert_eq!(payload["model"], DEFAULT_ROUTE_MODEL);
        let questions = payload["questions"].as_object().expect("questions map");
        assert_eq!(questions.len(), pb_count + 2);

        for (qid, q) in questions {
            let qtype = q["type"].as_str().expect("type");
            assert_ne!(
                qtype, "choice",
                "decide route must NEVER use choice softmax (qid={qid})"
            );
            if qid.starts_with("pb_") {
                assert_eq!(qtype, "score");
            } else {
                assert_eq!(qtype, "noul");
            }
        }

        let mut answers = serde_json::Map::new();
        for i in 0..pb_count {
            let score = match i {
                0 => 2.8, // threat-model
                2 => 2.3, // crash-test-and-qa
                1 => 1.9, // blast-radius (3rd highest — must be truncated by 0..=2 cap)
                _ => 0.2,
            };
            answers.insert(
                format!("pb_{i}"),
                json!({ "type": "score", "score": score, "probabilities": { "2": 0.5, "3": 0.5 }, "confidence": 0.8 }),
            );
        }
        answers.insert(
            "elevated_safety_risk".to_owned(),
            json!({ "type": "noul", "noul": 0.96, "confidence": 0.96 }),
        );
        answers.insert(
            "requires_winvm".to_owned(),
            json!({ "type": "noul", "noul": 0.93, "confidence": 0.93 }),
        );
        MockReply::ok_json(json!({
            "model": DEFAULT_ROUTE_MODEL,
            "answers": answers,
            "usage": { "input_tokens": 500, "cost": 0.00009 }
        }))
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
        "Refactor core file replacement helper",
        &playbooks,
        &sample_roles_catalog(),
        &RouteOptions {
            role: Some("tester".to_owned()),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("route online");

    assert_eq!(server.captured().len(), 1);
    assert_eq!(res.schema, "route.v1");
    assert_eq!(res.backend, RouteBackend::OpenrouterDecisions);
    assert_eq!(res.model.as_deref(), Some(DEFAULT_ROUTE_MODEL));
    assert!(!res.fallback_used);
    assert_eq!(
        res.selected_playbooks,
        vec!["threat-model", "crash-test-and-qa"]
    );
    assert!(res.risk_flags.contains(&"elevated_safety_risk".to_owned()));
    assert!(res.risk_flags.contains(&"requires_winvm".to_owned()));
    assert_eq!(res.recommended_tier, Tier::High);
    assert!(res.floor_applied);
    assert_eq!(res.mcp_profile, "windows-vm");
}

#[test]
fn route_and_rerank_429_failover_chains_work_in_both_directions() {
    // 1. decide route: liquid/d1.3-ultra (429) -> perplexity/pplx-decider-v1.3:free (200)
    let playbooks = builtin_playbooks();
    let pb_count = playbooks.len();
    let route_server = MockHttpServer::start(2, move |idx, req| {
        let body: Value = serde_json::from_str(&req.body).expect("json");
        if idx == 0 {
            assert_eq!(body["model"], DEFAULT_ROUTE_MODEL);
            MockReply::status_json(429, json!({"error": {"message": "429 burst"}}))
        } else {
            assert_eq!(body["model"], DEFAULT_ROUTE_FALLBACK_MODEL);
            let mut answers = serde_json::Map::new();
            for i in 0..pb_count {
                answers.insert(
                    format!("pb_{i}"),
                    json!({ "type": "score", "score": if i == 3 { 2.4 } else { 0.1 }, "confidence": 0.9 }),
                );
            }
            answers.insert(
                "elevated_safety_risk".to_owned(),
                json!({ "type": "noul", "noul": 0.10, "confidence": 0.90 }),
            );
            answers.insert(
                "requires_winvm".to_owned(),
                json!({ "type": "noul", "noul": 0.05, "confidence": 0.95 }),
            );
            MockReply::ok_json(json!({
                "model": DEFAULT_ROUTE_FALLBACK_MODEL,
                "answers": answers
            }))
        }
    });

    let route_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            route_server.url("/api/alpha/decisions"),
            route_server.url("/gemini"),
        )
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );

    let routed = route_with_catalogs(
        &route_client,
        "Run latency benchmarks before claiming speedup",
        &playbooks,
        &sample_roles_catalog(),
        &RouteOptions {
            role: Some("scout".to_owned()),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("route failover");
    assert_eq!(route_server.captured().len(), 2);
    assert!(routed.fallback_used);
    assert_eq!(routed.model.as_deref(), Some(DEFAULT_ROUTE_FALLBACK_MODEL));
    assert_eq!(routed.selected_playbooks, vec!["benchmark-checklist"]);
    assert_eq!(routed.recommended_tier, Tier::Medium);

    // 2. rerank-engram: perplexity/pplx-decider-v1.3:free (429) -> liquid/d1.3-ultra (200)
    let rerank_server = MockHttpServer::start(2, |idx, req| {
        let body: Value = serde_json::from_str(&req.body).expect("json");
        if idx == 0 {
            assert_eq!(body["model"], DEFAULT_RERANK_MODEL);
            MockReply::status_json(429, json!({"error": {"message": "free tier 429"}}))
        } else {
            assert_eq!(body["model"], DEFAULT_RERANK_FALLBACK_MODEL);
            MockReply::ok_json(json!({
                "model": DEFAULT_RERANK_FALLBACK_MODEL,
                "answers": {
                    "m_0": { "type": "score", "score": 2.6, "confidence": 0.9 },
                    "m_1": { "type": "score", "score": 0.1, "confidence": 0.9 }
                }
            }))
        }
    });

    let rerank_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            rerank_server.url("/api/alpha/decisions"),
            rerank_server.url("/gemini"),
        )
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );

    let reranked = rerank_engram(
        &rerank_client,
        &sample_boot_packet(),
        "Fix NTFS FileRenameInfoEx non-admin replace",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("rerank failover");
    assert_eq!(rerank_server.captured().len(), 2);
    let RerankResult::Filtered { ok, packet, stats } = reranked else {
        panic!("expected filtered rerank");
    };
    assert!(ok);
    assert!(stats.fallback_used);
    assert_eq!(stats.model.as_deref(), Some(DEFAULT_RERANK_FALLBACK_MODEL));
    assert_eq!(packet["data"]["hot"].as_array().expect("hot").len(), 2);
}

#[test]
fn roles_json_upward_only_floor_clamping_never_downgrades() {
    let roles = sample_roles_catalog();
    let playbooks = builtin_playbooks();
    let offline_client = Client::new(Config {
        offline: true,
        ..Config::default()
    })
    .expect("offline client");

    // Low-tier role (`tester`) touching navo-fs + Windows -> deterministically clamped UP to High.
    let win_route = route_with_catalogs(
        &offline_client,
        "Fix non-admin NTFS race in crates/navo-fs/src/durable_replace_windows.rs",
        &playbooks,
        &roles,
        &RouteOptions {
            role: Some("tester".to_owned()),
            requested_tier: Some(Tier::Low),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("win route");
    assert_eq!(win_route.recommended_tier, Tier::High);
    assert!(win_route.floor_applied);
    assert!(win_route.risk_flags.contains(&"navo-fs".to_owned()));
    assert!(win_route.risk_flags.contains(&"windows".to_owned()));
    assert!(win_route.risk_flags.contains(&"data-safety".to_owned()));
    assert_eq!(win_route.mcp_profile, "windows-vm");

    // `researcher` (low) touching security / cargo deny workflow -> clamped UP to High.
    let sec_route = route_with_catalogs(
        &offline_client,
        "Update .github/workflows/linux-quick.yml cargo deny security check",
        &playbooks,
        &roles,
        &RouteOptions {
            role: Some("researcher".to_owned()),
            requested_tier: Some(Tier::Low),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("sec route");
    assert_eq!(sec_route.recommended_tier, Tier::High);
    assert!(sec_route.floor_applied);
    assert!(sec_route.risk_flags.contains(&"security".to_owned()));

    // High-safety role (`architect`) on trivial typo brief -> NEVER downgraded even with requested_tier=Low!
    let arch_route = route_with_catalogs(
        &offline_client,
        "Fix typo 'teh' -> 'the' in README.md",
        &playbooks,
        &roles,
        &RouteOptions {
            role: Some("architect".to_owned()),
            requested_tier: Some(Tier::Low),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("arch route");
    assert_eq!(arch_route.recommended_tier, Tier::High);
    assert!(arch_route.selected_playbooks.is_empty());

    // `reviewer-cross` alias -> NEVER downgraded below High.
    let cross_route = route_with_catalogs(
        &offline_client,
        "Small documentation tweak",
        &playbooks,
        &roles,
        &RouteOptions {
            role: Some("reviewer-cross".to_owned()),
            requested_tier: Some(Tier::Low),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("cross route");
    assert_eq!(cross_route.recommended_tier, Tier::High);

    // Explicitly requested XHigh is NEVER downgraded.
    let xhigh_route = route_with_catalogs(
        &offline_client,
        "Small rename",
        &playbooks,
        &roles,
        &RouteOptions {
            role: Some("api-builder".to_owned()),
            requested_tier: Some(Tier::XHigh),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("xhigh route");
    assert_eq!(xhigh_route.recommended_tier, Tier::XHigh);
}

#[test]
fn route_offline_bm25_loads_manifest_and_picks_relevant_playbooks() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest_path = tmp.path().join("route-manifest.json");
    let roles_path = tmp.path().join("roles.json");
    std::fs::write(
        &manifest_path,
        json!({
            "entries": [
                {
                    "id": "threat-model",
                    "layer": "playbook",
                    "description": "Security threat model for TOCTOU, symlinks, NTFS reparse points, and sandbox boundaries",
                    "tags": ["security", "toctou", "ntfs", "symlink"],
                    "globs": ["**/durable_replace*.rs"]
                },
                {
                    "id": "ui-strings",
                    "layer": "playbook",
                    "description": "Review GUI and CLI micro-copy, tooltips, and help text",
                    "tags": ["ui", "copy", "tooltip"]
                },
                {
                    "id": "rust-rule",
                    "layer": "rule",
                    "description": "Not a playbook — must be filtered out"
                }
            ]
        })
        .to_string(),
    )
    .expect("write manifest");
    std::fs::write(
        &roles_path,
        serde_json::to_string(&sample_roles_catalog()).expect("roles json"),
    )
    .expect("write roles");

    let client = Client::new(Config {
        offline: true,
        ..Config::default()
    })
    .expect("offline client");

    let res = route_atom(
        &client,
        "Fix TOCTOU symlink race on NTFS in durable_replace_windows.rs",
        &RouteOptions {
            role: Some("api-builder".to_owned()),
            paths: vec!["crates/navo-fs/src/durable_replace_windows.rs".to_owned()],
            manifest_path: Some(manifest_path.clone()),
            roles_path: Some(roles_path.clone()),
            ..RouteOptions::default()
        },
    )
    .expect("route manifest");
    assert_eq!(res.selected_playbooks, vec!["threat-model"]);
    assert_eq!(res.recommended_tier, Tier::High);
    assert!(res.latency_ms < 25);

    // Also test CLI binary end-to-end with `--manifest`, `--roles`, and `--offline`.
    let bin = env!("CARGO_BIN_EXE_decide");
    let out = Command::new(bin)
        .args([
            "--offline",
            "route",
            "--brief",
            "Fix TOCTOU symlink race on NTFS",
            "--role",
            "api-builder",
            "--path",
            "crates/navo-fs/src/durable_replace_windows.rs",
            "--manifest",
            manifest_path.to_str().expect("utf8"),
            "--roles",
            roles_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run decide route cli");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse route stdout");
    assert_eq!(parsed["schema"], "route.v1");
    assert_eq!(parsed["selected_playbooks"], json!(["threat-model"]));
    assert_eq!(parsed["recommended_tier"], "high");
    assert_eq!(parsed["mcp_profile"], "windows-vm");
}

#[test]
fn route_noul_below_090_does_not_raise_risk_flags() {
    let playbooks = builtin_playbooks();
    let pb_count = playbooks.len();
    let server = MockHttpServer::start(1, move |_idx, _req| {
        let mut answers = serde_json::Map::new();
        for i in 0..pb_count {
            answers.insert(
                format!("pb_{i}"),
                json!({ "type": "score", "score": 0.4, "confidence": 0.9 }),
            );
        }
        // Below 0.90 calibration threshold -> must NOT raise risk flags or clamp upward!
        answers.insert(
            "elevated_safety_risk".to_owned(),
            json!({ "type": "noul", "noul": 0.85, "confidence": 0.85 }),
        );
        answers.insert(
            "requires_winvm".to_owned(),
            json!({ "type": "noul", "noul": 0.89, "confidence": 0.89 }),
        );
        MockReply::ok_json(json!({
            "model": DEFAULT_ROUTE_MODEL,
            "answers": answers
        }))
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
        "Rename internal helper variable in docs generator",
        &playbooks,
        &sample_roles_catalog(),
        &RouteOptions {
            role: Some("researcher".to_owned()),
            ..RouteOptions::default()
        },
        Instant::now(),
    )
    .expect("route low confidence");
    assert!(res.selected_playbooks.is_empty());
    assert!(res.risk_flags.is_empty());
    assert_eq!(res.recommended_tier, Tier::Low);
    assert!(!res.floor_applied);
}

#[test]
fn cli_supports_playbooks_dir_and_extract_data_only() {
    let tmp = TempDir::new().expect("tempdir");
    let pb_dir = tmp.path().join("playbooks");
    std::fs::create_dir_all(&pb_dir).expect("mkdir playbooks");
    std::fs::write(
        pb_dir.join("silent-failures.md"),
        "# Playbook: Silent Failures (`silent-failures`)\n\nAudit diffs for swallowed errors, overly broad catches, or misleading failure telemetry.\n",
    )
    .expect("write md");

    let bin = env!("CARGO_BIN_EXE_decide");
    let route_out = Command::new(bin)
        .args([
            "--offline",
            "route",
            "--brief",
            "Audit swallowed errors and silent failures in fallback telemetry",
            "--playbooks-dir",
            pb_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("route playbooks-dir");
    assert!(route_out.status.success());
    let route_json: Value = serde_json::from_slice(&route_out.stdout).expect("route json");
    assert_eq!(route_json["selected_playbooks"], json!(["silent-failures"]));

    let mut child = Command::new(bin)
        .args([
            "extract",
            "--schema",
            "failure.v1",
            "--from-ci-slice",
            "--data-only",
        ])
        .env_remove("OPENROUTER_API_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn extract data-only");
    let stage0_green = make_ir_v1(
        true,
        "clean",
        json!({
            "error_code": null,
            "primary_file": null,
            "line_number": null,
            "failing_test": null
        }),
        false,
        "",
    );
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stage0_green.as_bytes())
        .expect("write");
    let ext_out = child.wait_with_output().expect("wait");
    assert!(ext_out.status.success());
    let ext_json: Value = serde_json::from_slice(&ext_out.stdout).expect("data-only json");
    assert_eq!(
        ext_json,
        json!({
            "error_code": null,
            "primary_file": null,
            "line_number": null,
            "failing_test": null
        })
    );
}
