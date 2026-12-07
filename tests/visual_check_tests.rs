#![forbid(unsafe_code)]
//! Integration tests for ELR v2.1 Atom A9 (`decide visual-check`, D928).
//!
//! Verifies:
//! 1. Strict zero-egress fail-closed ordering (exit 1, 0 sockets dialed, zero GEMINI_API_KEY
//!    reads, zero image reads) under `.engram/no-egress` (on `--image` or CWD),
//!    `DECIDE_OFFLINE=1`, and `--offline`.
//! 2. Mock HTTP server (`Client::with_endpoints`) proving `POST /v1beta/decisions` receives
//!    `gemini-decision-1` + base64 PNG image block + default & custom checks.
//! 3. Folding BOTH default AND custom check failures into `passed: false` & `defects_detected`.
//! 4. Complete stripping of upstream HTTP 500 response body & secret echoes.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tempfile::TempDir;

use engram_reflex::{
    Client, Config, Provider, SecretString, VISUAL_CHECK_MODEL, VISUAL_CHECK_SCHEMA,
    VisualCheckOptions, VisualCheckResult, visual_check,
};

// Minimal valid 1x1 PNG bytes.
const TINY_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
    0x44, 0xAE, 0x42, 0x60, 0x82,
];

#[derive(Debug, Clone)]
struct CapturedReq {
    path: String,
    body: String,
}

struct MockReply {
    status: u16,
    body: String,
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
                let reason = if reply.status == 200 { "OK" } else { "Error" };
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
        format!("http://{}/v1beta/decisions", self.addr)
    }

    fn assert_zero_connections(mut self) {
        self.stop.store(1, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        assert_eq!(
            self.connections.load(Ordering::SeqCst),
            0,
            "expected ZERO TCP connections under zero-egress/offline"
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

fn run_decide(
    cwd: &Path,
    home: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_decide"));
    cmd.current_dir(cwd)
        .args(args)
        .env("HOME", home)
        .env("DECIDE_CONFIG", home.join("no-config.json"))
        .env_remove("GEMINI_API_KEY")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run decide")
}

fn assert_offline_blocked_cli(output: &std::process::Output) {
    assert_eq!(
        output.status.code(),
        Some(1),
        "must fail closed with exit 1; stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let val: Value = serde_json::from_slice(&output.stdout).expect("structured JSON on stdout");
    assert_eq!(val["ok"], false);
    assert_eq!(val["schema"], VISUAL_CHECK_SCHEMA);
    assert_eq!(val["error"]["code"], "offline_blocked");
    assert_eq!(val["offline"], true);
    assert_eq!(val["sockets_dialed"], 0);
}

#[test]
fn fail_closed_zero_sockets_and_no_key_read_under_no_egress_env_and_offline() {
    let guard = ZeroConnectionGuard::start();
    let home = TempDir::new().expect("empty home with zero secrets");
    let clean_dir = TempDir::new().expect("clean dir");

    // Case 1: .engram/no-egress on --image repo ancestor (even when image does not exist
    // and GEMINI_API_KEY is unset -> proves zero-egress runs BEFORE key & image reads!)
    let protected_repo = TempDir::new().expect("protected repo");
    std::fs::create_dir_all(protected_repo.path().join(".git")).expect("git");
    std::fs::create_dir_all(protected_repo.path().join(".engram")).expect("engram");
    std::fs::write(protected_repo.path().join(".engram/no-egress"), "").expect("sentinel");
    let protected_png = protected_repo.path().join("ui/missing.png");

    let out_sentinel_img = run_decide(
        clean_dir.path(),
        home.path(),
        &[
            "visual-check",
            "--image",
            protected_png.to_str().expect("utf8"),
            "--compact",
        ],
        &[],
    );
    assert_offline_blocked_cli(&out_sentinel_img);

    // Case 2: .engram/no-egress on CWD
    let clean_png = clean_dir.path().join("shot.png");
    std::fs::write(&clean_png, TINY_PNG).expect("write png");
    let out_sentinel_cwd = run_decide(
        protected_repo.path(),
        home.path(),
        &["visual-check", "--image", clean_png.to_str().expect("utf8")],
        &[],
    );
    assert_offline_blocked_cli(&out_sentinel_cwd);

    // Case 3: DECIDE_OFFLINE=1
    let out_env = run_decide(
        clean_dir.path(),
        home.path(),
        &["visual-check", "--image", clean_png.to_str().expect("utf8")],
        &[("DECIDE_OFFLINE", "1")],
    );
    assert_offline_blocked_cli(&out_env);

    // Case 4: --offline flag
    let out_flag = run_decide(
        clean_dir.path(),
        home.path(),
        &[
            "visual-check",
            "--image",
            clean_png.to_str().expect("utf8"),
            "--offline",
        ],
        &[],
    );
    assert_offline_blocked_cli(&out_flag);

    // Case 5: Library-level zero-egress against bound TCP guard with NO GEMINI_API_KEY
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(guard.url(), guard.url());
    let lib_res = visual_check(&client, &protected_png, &VisualCheckOptions::default());
    let lib_val = serde_json::to_value(&lib_res).expect("serialize");
    assert_eq!(lib_val["ok"], false);
    assert_eq!(lib_val["schema"], VISUAL_CHECK_SCHEMA);
    assert_eq!(lib_val["error"]["code"], "offline_blocked");
    assert_eq!(lib_val["offline"], true);
    assert_eq!(lib_val["sockets_dialed"], 0);

    guard.assert_zero_connections();
}

#[test]
fn mock_gemini_posts_v1beta_decisions_and_folds_custom_failure() {
    let tmp = TempDir::new().expect("tempdir");
    let png_path = tmp.path().join("gpui-panel.png");
    std::fs::write(&png_path, TINY_PNG).expect("write png");
    let expected_b64 = STANDARD.encode(TINY_PNG);
    let expected_b64_clone = expected_b64.clone();

    // 1. Custom check fails while all 4 default checks pass -> passed: false, defects_detected has custom check!
    let server = MockHttpServer::start(1, move |_idx, req| {
        assert_eq!(req.path, "/v1beta/decisions");
        let payload: Value = serde_json::from_str(&req.body).expect("valid json");
        assert_eq!(payload["model"], VISUAL_CHECK_MODEL);

        let input = payload["input"].as_array().expect("multimodal blocks");
        let img_block = input
            .iter()
            .find(|b| b["type"] == "image")
            .expect("base64 image block");
        assert_eq!(img_block["mime_type"], "image/png");
        assert_eq!(img_block["data"], expected_b64_clone);

        let questions = payload["questions"].as_object().expect("questions");
        for required in [
            "blank_or_crashed",
            "clipped_or_overlapping_text",
            "broken_layout_or_theme",
            "horizontal_overflow",
            "sidebar_clipped",
        ] {
            assert!(questions.contains_key(required), "missing check {required}");
        }

        MockReply {
            status: 200,
            body: json!({
                "model": VISUAL_CHECK_MODEL,
                "answers": {
                    "blank_or_crashed": { "type": "noul", "noul": 0.01, "confidence": 0.99 },
                    "clipped_or_overlapping_text": { "type": "noul", "noul": 0.04, "confidence": 0.96 },
                    "broken_layout_or_theme": { "type": "noul", "noul": 0.03, "confidence": 0.97 },
                    "horizontal_overflow": { "type": "noul", "noul": 0.05, "confidence": 0.95 },
                    "sidebar_clipped": { "type": "noul", "noul": 0.87, "confidence": 0.87 }
                }
            })
            .to_string(),
        }
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            server.url("/unused-openrouter"),
            server.url("/v1beta/decisions"),
        )
        .with_api_key(
            Provider::Gemini,
            SecretString::new("AIzaSyFakeTestSecret999"),
        );

    let mut custom_checks = BTreeMap::new();
    custom_checks.insert(
        "sidebar_clipped".to_owned(),
        "Is the left sidebar label truncated or clipped?".to_owned(),
    );
    let opts = VisualCheckOptions {
        custom_checks,
        threshold: 0.5,
        timeout_ms: 800,
        offline: false,
    };

    let res = visual_check(&client, &png_path, &opts);
    let captured = server.finish();
    assert_eq!(captured.len(), 1);

    match res {
        VisualCheckResult::Evaluated {
            ok,
            schema,
            model,
            passed,
            threshold,
            defects_detected,
            checks,
            ..
        } => {
            assert!(ok);
            assert_eq!(schema, VISUAL_CHECK_SCHEMA);
            assert_eq!(model, VISUAL_CHECK_MODEL);
            assert!(!passed, "custom check failure must fold into passed=false");
            assert!((threshold - 0.5).abs() < f64::EPSILON);
            assert_eq!(defects_detected, vec!["sidebar_clipped"]);
            assert_eq!(checks.len(), 5);
            assert!(checks["sidebar_clipped"].detected);
            assert!(!checks["horizontal_overflow"].detected);
        }
        other => panic!("expected Evaluated result, got {other:?}"),
    }
}

#[test]
fn http_500_strips_upstream_body_and_secret_echo() {
    let tmp = TempDir::new().expect("tempdir");
    let png_path = tmp.path().join("gpui-panel.png");
    std::fs::write(&png_path, TINY_PNG).expect("write png");

    let fake_secret = "AIzaSySuperSecretLeakTest777";
    let err_server = MockHttpServer::start(1, move |_idx, _req| MockReply {
        status: 500,
        body: format!(
            "{{\"error\":\"upstream internal dump key={fake_secret} trace=db_password_raw\"}}"
        ),
    });
    let err_client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            err_server.url("/unused-openrouter"),
            err_server.url("/v1beta/decisions"),
        )
        .with_api_key(Provider::Gemini, SecretString::new(fake_secret));

    let err_res = visual_check(&err_client, &png_path, &VisualCheckOptions::default());
    let _ = err_server.finish();
    let err_json = serde_json::to_string(&err_res).expect("json");
    assert!(!err_res.is_ok());
    assert!(
        !err_json.contains(fake_secret),
        "secret leaked in error JSON: {err_json}"
    );
    assert!(
        !err_json.contains("db_password_raw"),
        "raw HTTP 500 body leaked in error JSON: {err_json}"
    );
    let err_val: Value = serde_json::from_str(&err_json).expect("val");
    assert_eq!(err_val["schema"], VISUAL_CHECK_SCHEMA);
    assert_eq!(err_val["error"]["code"], "upstream_error");
    assert_eq!(err_val["error"]["message"], "provider server error");
}

#[test]
fn rejects_non_image_media_without_dialing_sockets() {
    let guard = ZeroConnectionGuard::start();
    let tmp = TempDir::new().expect("tempdir");
    let pdf_path = tmp.path().join("doc.pdf");
    std::fs::write(&pdf_path, b"%PDF-1.4\nfake").expect("write pdf");

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(guard.url(), guard.url())
        .with_api_key(Provider::Gemini, SecretString::new("AIzaSyUnused"));

    let res = visual_check(&client, &pdf_path, &VisualCheckOptions::default());
    let val = serde_json::to_value(&res).expect("val");
    assert_eq!(val["ok"], false);
    assert_eq!(val["error"]["code"], "invalid_input");
    assert_eq!(val["sockets_dialed"], 0);
    guard.assert_zero_connections();
}

#[test]
fn mock_gemini_clean_screenshot_passes_and_respects_threshold() {
    let tmp = TempDir::new().expect("tempdir");
    let png_path = tmp.path().join("clean-ui.png");
    std::fs::write(&png_path, TINY_PNG).expect("write png");

    let server = MockHttpServer::start(1, |_idx, _req| MockReply {
        status: 200,
        body: json!({
            "model": VISUAL_CHECK_MODEL,
            "answers": {
                "blank_or_crashed": { "type": "noul", "noul": 0.02, "confidence": 0.98 },
                "clipped_or_overlapping_text": { "type": "noul", "noul": 0.05, "confidence": 0.95 },
                "broken_layout_or_theme": { "type": "noul", "noul": 0.04, "confidence": 0.96 },
                "horizontal_overflow": { "type": "noul", "noul": 0.35, "confidence": 0.65 }
            }
        })
        .to_string(),
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/unused"), server.url("/v1beta/decisions"))
        .with_api_key(Provider::Gemini, SecretString::new("AIzaSyCleanTest"));

    let res = visual_check(&client, &png_path, &VisualCheckOptions::default());
    let _ = server.finish();

    match res {
        VisualCheckResult::Evaluated {
            ok,
            passed,
            defects_detected,
            checks,
            ..
        } => {
            assert!(ok);
            assert!(passed);
            assert!(defects_detected.is_empty());
            assert_eq!(checks.len(), 4);
            assert!(!checks["horizontal_overflow"].detected);
        }
        other => panic!("expected Evaluated pass, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn symlink_image_into_no_egress_dir_blocks_with_zero_sockets() {
    use std::os::unix::fs::symlink;

    let guard = ZeroConnectionGuard::start();
    let home = TempDir::new().expect("home");
    let clean_dir = TempDir::new().expect("clean");
    let protected_repo = TempDir::new().expect("protected");
    std::fs::create_dir_all(protected_repo.path().join(".git")).expect("git");
    std::fs::create_dir_all(protected_repo.path().join(".engram")).expect("engram");
    std::fs::write(protected_repo.path().join(".engram/no-egress"), "").expect("sentinel");
    let real_png = protected_repo.path().join("secret-ui.png");
    std::fs::write(&real_png, TINY_PNG).expect("write png");

    let link_png = clean_dir.path().join("alias.png");
    symlink(&real_png, &link_png).expect("symlink");

    // Library call
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(guard.url(), guard.url())
        .with_api_key(Provider::Gemini, SecretString::new("AIzaSyUnused"));
    let lib_res = visual_check(&client, &link_png, &VisualCheckOptions::default());
    let lib_val = serde_json::to_value(&lib_res).expect("val");
    assert_eq!(lib_val["ok"], false);
    assert_eq!(lib_val["error"]["code"], "offline_blocked");
    assert_eq!(lib_val["offline"], true);
    assert_eq!(lib_val["sockets_dialed"], 0);

    // CLI call
    let out = run_decide(
        clean_dir.path(),
        home.path(),
        &["visual-check", "--image", link_png.to_str().expect("utf8")],
        &[],
    );
    assert_offline_blocked_cli(&out);
    guard.assert_zero_connections();
}

#[test]
fn rejects_invalid_threshold_timeout_duplicate_and_builtin_check_ids_zero_sockets() {
    let guard = ZeroConnectionGuard::start();
    let home = TempDir::new().expect("home");
    let tmp = TempDir::new().expect("tmp");
    let png_path = tmp.path().join("shot.png");
    std::fs::write(&png_path, TINY_PNG).expect("png");

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(guard.url(), guard.url())
        .with_api_key(Provider::Gemini, SecretString::new("AIzaSyUnused"));

    // Invalid thresholds: NaN, <0, >1
    for bad_threshold in [f64::NAN, -0.01, 1.01] {
        let opts = VisualCheckOptions {
            threshold: bad_threshold,
            ..Default::default()
        };
        let val = serde_json::to_value(visual_check(&client, &png_path, &opts)).expect("json");
        assert_eq!(val["ok"], false);
        assert_eq!(val["schema"], VISUAL_CHECK_SCHEMA);
        assert_eq!(val["error"]["code"], "invalid_input");
        assert_eq!(val["sockets_dialed"], 0);
    }

    // timeout_ms == 0
    let zero_timeout = VisualCheckOptions {
        timeout_ms: 0,
        ..Default::default()
    };
    let val_to =
        serde_json::to_value(visual_check(&client, &png_path, &zero_timeout)).expect("json");
    assert_eq!(val_to["ok"], false);
    assert_eq!(val_to["error"]["code"], "invalid_input");
    assert_eq!(val_to["sockets_dialed"], 0);

    // Library: custom check colliding with built-in ID & whitespace-duplicate ID
    let mut builtin_collision = BTreeMap::new();
    builtin_collision.insert("blank_or_crashed".to_owned(), "Always false?".to_owned());
    let val_col = serde_json::to_value(visual_check(
        &client,
        &png_path,
        &VisualCheckOptions {
            custom_checks: builtin_collision,
            ..Default::default()
        },
    ))
    .expect("json");
    assert_eq!(val_col["ok"], false);
    assert_eq!(val_col["error"]["code"], "invalid_input");
    assert_eq!(val_col["sockets_dialed"], 0);

    let mut ws_dup = BTreeMap::new();
    ws_dup.insert("nav".to_owned(), "Check A".to_owned());
    ws_dup.insert(" nav ".to_owned(), "Check B".to_owned());
    let val_ws_dup = serde_json::to_value(visual_check(
        &client,
        &png_path,
        &VisualCheckOptions {
            custom_checks: ws_dup,
            ..Default::default()
        },
    ))
    .expect("json");
    assert_eq!(val_ws_dup["ok"], false);
    assert_eq!(val_ws_dup["error"]["code"], "invalid_input");
    assert_eq!(val_ws_dup["sockets_dialed"], 0);

    // CLI: malformed --check, duplicate --check, built-in collision -> typed visual_check.v1 JSON error
    for bad_args in [
        vec![
            "visual-check",
            "--image",
            png_path.to_str().expect("utf8"),
            "--check",
            "missing_equals",
        ],
        vec![
            "visual-check",
            "--image",
            png_path.to_str().expect("utf8"),
            "--check",
            "dup=First?",
            "--check",
            "dup=Second?",
        ],
        vec![
            "visual-check",
            "--image",
            png_path.to_str().expect("utf8"),
            "--check",
            "horizontal_overflow=Override?",
        ],
    ] {
        let out = run_decide(tmp.path(), home.path(), &bad_args, &[]);
        assert_eq!(out.status.code(), Some(1), "args={bad_args:?}");
        let val: Value = serde_json::from_slice(&out.stdout).expect("typed visual_check.v1 json");
        assert_eq!(val["ok"], false);
        assert_eq!(val["schema"], VISUAL_CHECK_SCHEMA);
        assert_eq!(val["error"]["code"], "invalid_input");
        assert_eq!(val["sockets_dialed"], 0);
    }

    guard.assert_zero_connections();
}

#[test]
fn scrubs_home_path_and_tracks_zero_sockets_on_pre_dial_errors() {
    let guard = ZeroConnectionGuard::start();
    let fake_home = TempDir::new().expect("fake home");
    let clean_cwd = TempDir::new().expect("cwd");
    let home_str = fake_home.path().to_str().expect("utf8");

    // 1. CLI missing image inside $HOME -> error message must scrub $HOME to ~
    let missing_img = fake_home.path().join("shots/missing.png");
    let out_missing = run_decide(
        clean_cwd.path(),
        fake_home.path(),
        &[
            "visual-check",
            "--image",
            missing_img.to_str().expect("utf8"),
        ],
        &[],
    );
    assert_eq!(out_missing.status.code(), Some(1));
    let stdout_missing = String::from_utf8_lossy(&out_missing.stdout);
    assert!(
        !stdout_missing.contains(home_str),
        "HOME path leaked in missing-image error: {stdout_missing}"
    );
    assert!(
        stdout_missing.contains("~/shots/missing.png"),
        "expected ~ scrubbed path: {stdout_missing}"
    );

    // 2. CLI non-image inside $HOME -> error message must scrub $HOME to ~
    let pdf_in_home = fake_home.path().join("shots/doc.pdf");
    std::fs::create_dir_all(pdf_in_home.parent().expect("parent")).expect("mkdir");
    std::fs::write(&pdf_in_home, b"%PDF-1.4\nfake").expect("pdf");
    let out_pdf = run_decide(
        clean_cwd.path(),
        fake_home.path(),
        &[
            "visual-check",
            "--image",
            pdf_in_home.to_str().expect("utf8"),
        ],
        &[],
    );
    assert_eq!(out_pdf.status.code(), Some(1));
    let stdout_pdf = String::from_utf8_lossy(&out_pdf.stdout);
    assert!(
        !stdout_pdf.contains(home_str),
        "HOME path leaked in non-image error: {stdout_pdf}"
    );

    // 3. .engram/no-egress sentinel inside $HOME -> offline_blocked, 0 sockets, $HOME scrubbed
    let protected_in_home = fake_home.path().join("secret-repo");
    std::fs::create_dir_all(protected_in_home.join(".git")).expect("git");
    std::fs::create_dir_all(protected_in_home.join(".engram")).expect("engram");
    std::fs::write(protected_in_home.join(".engram/no-egress"), "").expect("sentinel");
    let out_sentinel_home = run_decide(
        clean_cwd.path(),
        fake_home.path(),
        &[
            "visual-check",
            "--image",
            protected_in_home.join("ui.png").to_str().expect("utf8"),
        ],
        &[],
    );
    assert_offline_blocked_cli(&out_sentinel_home);
    let stdout_sentinel = String::from_utf8_lossy(&out_sentinel_home.stdout);
    assert!(
        !stdout_sentinel.contains(home_str),
        "HOME path leaked in no-egress error: {stdout_sentinel}"
    );
    guard.assert_zero_connections();
}

#[test]
fn tracks_zero_sockets_and_scrubs_home_on_pre_dial_secrets_error() {
    let guard = ZeroConnectionGuard::start();
    let fake_home = TempDir::new().expect("fake home");
    let clean_cwd = TempDir::new().expect("cwd");
    let home_str = fake_home.path().to_str().expect("utf8");

    // Pre-dial error (unreadable non-UTF-8 secrets file inside $HOME, NOT "missing API key")
    // -> sockets_dialed == 0 AND $HOME scrubbed from error JSON
    let png_path = clean_cwd.path().join("shot.png");
    std::fs::write(&png_path, TINY_PNG).expect("png");
    let bad_secrets = fake_home.path().join("bad-secrets.env");
    std::fs::write(&bad_secrets, [0xff_u8, 0xfe, 0xfd]).expect("write invalid utf8 secrets");
    let cfg_path = clean_cwd.path().join("cfg.json");
    std::fs::write(
        &cfg_path,
        json!({ "secrets_file": bad_secrets.to_str().expect("utf8") }).to_string(),
    )
    .expect("write cfg");
    let out_secrets = run_decide(
        clean_cwd.path(),
        fake_home.path(),
        &[
            "--config",
            cfg_path.to_str().expect("utf8"),
            "visual-check",
            "--image",
            png_path.to_str().expect("utf8"),
        ],
        &[],
    );
    assert_eq!(out_secrets.status.code(), Some(1));
    let stdout_secrets = String::from_utf8_lossy(&out_secrets.stdout);
    assert!(
        !stdout_secrets.contains(home_str),
        "HOME path leaked in secrets error: {stdout_secrets}"
    );
    assert!(
        stdout_secrets.contains("~/bad-secrets.env"),
        "expected scrubbed ~/bad-secrets.env, got: {stdout_secrets}"
    );
    let val: Value = serde_json::from_str(&stdout_secrets).expect("val");
    assert_eq!(val["ok"], false);
    assert_eq!(val["error"]["code"], "upstream_error");
    assert_eq!(
        val["sockets_dialed"], 0,
        "pre-dial secrets error must report sockets_dialed == 0, got {val}"
    );

    guard.assert_zero_connections();
}

#[test]
fn rejects_out_of_range_confidence_in_visual_check() {
    let tmp = TempDir::new().expect("tmp");
    let png_path = tmp.path().join("shot.png");
    std::fs::write(&png_path, TINY_PNG).expect("png");

    for bad_conf in [1.5, -0.2] {
        let server = MockHttpServer::start(1, move |_idx, _req| {
            MockReply {
            status: 200,
            body: json!({
                "model": VISUAL_CHECK_MODEL,
                "answers": {
                    "blank_or_crashed": { "type": "noul", "noul": 0.02, "confidence": bad_conf },
                    "clipped_or_overlapping_text": { "type": "noul", "noul": 0.05, "confidence": 0.95 },
                    "broken_layout_or_theme": { "type": "noul", "noul": 0.04, "confidence": 0.96 },
                    "horizontal_overflow": { "type": "noul", "noul": 0.05, "confidence": 0.95 }
                }
            })
            .to_string(),
        }
        });

        let client = Client::new(Config::default())
            .expect("client")
            .with_endpoints(server.url("/unused"), server.url("/v1beta/decisions"))
            .with_api_key(Provider::Gemini, SecretString::new("AIzaSyTest"));

        let res = visual_check(&client, &png_path, &VisualCheckOptions::default());
        let _ = server.finish();
        let val = serde_json::to_value(&res).expect("val");
        assert_eq!(val["ok"], false, "bad_conf={bad_conf} must fail: {val}");
        assert_eq!(val["error"]["code"], "invalid_response");
        assert_eq!(val["sockets_dialed"], 1);
    }
}
