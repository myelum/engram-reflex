#![forbid(unsafe_code)]
//! Comprehensive offline unit + local loopback HTTP mock server integration tests.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tempfile::TempDir;

use engram_reflex::secret::{expand_tilde_with_env, load_api_key_with_env, parse_env_file};
use engram_reflex::{
    Client, Config, DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DECIDE_BASE_URL_ENV,
    DECIDE_CUSTOM_API_KEY_ENV, DECIDE_OFFLINE_ENV, DecisionRequest, ENGRAM_RERANK_OFFLINE_ENV,
    Provider, Question, RerankResult, SecretString, WorkflowOptions, check_ui,
    find_no_egress_sentinel, rerank_engram, review_risk, triage_memory, validate_base_url,
    validate_base_url_with_policy,
};

const SAMPLE_PNG_B64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

#[derive(Debug, Clone)]
struct CapturedRequest {
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

struct MockReply {
    status: u16,
    body: String,
    delay: Duration,
}

impl MockReply {
    fn ok_json(val: Value) -> Self {
        Self {
            status: 200,
            body: val.to_string(),
            delay: Duration::ZERO,
        }
    }

    fn status_json(status: u16, val: Value) -> Self {
        Self {
            status,
            body: val.to_string(),
            delay: Duration::ZERO,
        }
    }
}

struct MockServer {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start<F>(expected_requests: usize, handler: F) -> Self
    where
        F: Fn(&CapturedRequest) -> MockReply + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let handle = thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let req = read_http_request(&mut stream);
                captured_clone.lock().expect("lock").push(req.clone());
                let reply = handler(&req);
                if !reply.delay.is_zero() {
                    thread::sleep(reply.delay);
                }
                let reason = match reply.status {
                    200 => "OK",
                    401 => "Unauthorized",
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

    fn captured(&self) -> Vec<CapturedRequest> {
        self.captured.lock().expect("lock").clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> CapturedRequest {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]);
            for line in head.lines().skip(1) {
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

    let end = header_end.unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body_bytes = if end <= buf.len() {
        &buf[end..buf.len().min(end + content_length)]
    } else {
        &[]
    };
    CapturedRequest {
        path,
        headers,
        body: String::from_utf8_lossy(body_bytes).into_owned(),
    }
}

fn sample_boot_packet() -> Value {
    json!({
        "v": 1,
        "ok": true,
        "data": {
            "snapshot": "abc123",
            "asOf": "2026-12-06T08:00:00Z",
            "hot": [
                {
                    "id": "INV-pinned",
                    "kind": "invariant",
                    "pinned": true,
                    "heat": 1000,
                    "text": "Always run cargo fmt, clippy, nextest, deny."
                },
                {
                    "id": "INV-wal",
                    "kind": "invariant",
                    "heat": 950,
                    "text": "Writable SQLite closes must keep WAL sidecars with SidecarKeeper."
                },
                {
                    "id": "DEC-web-1",
                    "kind": "decision",
                    "heat": 850,
                    "title": "Keep old React sources in web/",
                    "text": "Owner chose to keep unused React sources in web/."
                },
                {
                    "id": "DEC-web-2",
                    "kind": "decision",
                    "heat": 840,
                    "title": "Prototype v4 shelf-life chart",
                    "text": "Replace half-life curves with shelf-life chart on product site."
                },
                {
                    "id": "F-lease",
                    "kind": "finding",
                    "heat": 780,
                    "title": "Rust lease replay edge case",
                    "text": "Lease fencing tokens must reject stale replay after TTL expiry."
                }
            ],
            "ready": [{"id": "T-1", "title": "Fix WAL locking"}],
            "latestHandoff": {"id": "84", "summary": "Completed audits."}
        },
        "truncated": false
    })
}

fn sample_png_bytes() -> Vec<u8> {
    STANDARD.decode(SAMPLE_PNG_B64).expect("decode sample png")
}

#[test]
fn secret_string_always_redacts_in_debug_and_display() {
    let secret = SecretString::new("sk-or-v1-never-print-this-123456");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert!(!format!("{secret:?}").contains("never-print"));
}

#[test]
fn config_defaults_validation_and_anthropic_env_refusal() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = Config::load(Some(&tmp.path().join("missing.json"))).expect("defaults");
    assert_eq!(cfg.default_text_provider, Provider::OpenRouter);
    assert_eq!(cfg.default_multimodal_provider, Provider::Gemini);
    assert_eq!(cfg.timeout_ms, 5000);

    let bad_provider = tmp.path().join("bad-provider.json");
    std::fs::write(&bad_provider, r#"{"default_text_provider":"bogus"}"#).expect("write");
    assert!(Config::load(Some(&bad_provider)).is_err());

    let bad_anthropic = tmp.path().join("bad-anthropic.json");
    std::fs::write(
        &bad_anthropic,
        r#"{"secrets_file":"~/.config/secrets/anthropic.env"}"#,
    )
    .expect("write");
    let err = Config::load(Some(&bad_anthropic)).expect_err("must refuse anthropic.env");
    assert!(err.contains("anthropic.env"));
}

#[test]
fn api_key_prefers_env_over_file_and_forbids_anthropic_env() {
    let tmp = TempDir::new().expect("tempdir");
    let secrets = tmp.path().join("ai-keys.env");
    std::fs::write(
        &secrets,
        "export OPENROUTER_API_KEY=\"or-file-secret-999\"\n\
         GEMINI_API_KEY='gm-file-secret-888'\n\
         ANTHROPIC_API_KEY=sk-ant-must-be-ignored\n",
    )
    .expect("write");

    let parsed = parse_env_file(&secrets).expect("parse env file");
    assert!(!parsed.contains_key("ANTHROPIC_API_KEY"));
    assert_eq!(parsed.len(), 2);

    let or_from_file = load_api_key_with_env(
        Provider::OpenRouter,
        secrets.to_str().expect("utf8"),
        |_| None,
    )
    .expect("from file");
    assert_eq!(or_from_file.expose(), "or-file-secret-999");

    let gm_from_file =
        load_api_key_with_env(Provider::Gemini, secrets.to_str().expect("utf8"), |_| None)
            .expect("from file");
    assert_eq!(gm_from_file.expose(), "gm-file-secret-888");

    let or_from_env =
        load_api_key_with_env(Provider::OpenRouter, secrets.to_str().expect("utf8"), |k| {
            if k == "OPENROUTER_API_KEY" {
                Some("or-env-secret-777".to_owned())
            } else {
                None
            }
        })
        .expect("from env");
    assert_eq!(or_from_env.expose(), "or-env-secret-777");

    let anthropic = tmp.path().join("anthropic.env");
    std::fs::write(&anthropic, "OPENROUTER_API_KEY=must-never-be-read\n").expect("write");
    let err = load_api_key_with_env(
        Provider::OpenRouter,
        anthropic.to_str().expect("utf8"),
        |_| None,
    )
    .expect_err("must refuse anthropic.env");
    assert!(err.contains("anthropic.env"));
}

#[test]
fn openrouter_schema_criteria_normalization_and_noul_confidence_synthesis() {
    let server = MockServer::start(1, |_req| {
        MockReply::ok_json(json!({
            "model": "perplexity/pplx-decider-v1.3-20261112",
            "answers": {
                "urgent": { "type": "noul", "noul": 0.92 },
                "team": {
                    "type": "choice",
                    "choice": "infra",
                    "probabilities": { "infra": 0.9, "billing": 0.1 },
                    "confidence": 0.8
                },
                "sev": {
                    "type": "score",
                    "score": 1.85,
                    "legend": { "0": "low", "1": "med", "2": "high" },
                    "probabilities": { "0": 0.05, "1": 0.05, "2": 0.9 },
                    "confidence": 0.85
                }
            },
            "usage": { "input_tokens": 111, "cost": 0 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    // Verify legacy `options` and `levels` normalize into canonical `criteria`
    let raw_questions: BTreeMap<String, Question> = serde_json::from_value(json!({
        "urgent": { "type": "noul", "instructions": "Urgent?" },
        "team": { "type": "choice", "instructions": "Team?", "options": ["infra", "billing"] },
        "sev": { "type": "score", "instructions": "Severity?", "levels": ["low", "med", "high"] }
    }))
    .expect("deserialize questions");

    let req = DecisionRequest {
        text: "503 outage".to_owned(),
        questions: raw_questions,
        ..Default::default()
    };

    let out = client.decide(&req);
    assert!(out.ok);
    assert_eq!(out.provider, Provider::OpenRouter);
    assert_eq!(out.model, "perplexity/pplx-decider-v1.3-20261112");
    assert_eq!(out.cost_usd, Some(0.0));
    assert_eq!(out.input_tokens, Some(111));

    let urgent = &out.answers["urgent"];
    assert_eq!(urgent.as_bool(), Some(true));
    assert!((urgent.confidence - 0.92).abs() < 1e-6);
    assert!((urgent.probabilities["false"] - 0.08).abs() < 1e-6);
    assert_eq!(out.answers["team"].as_str(), Some("infra"));
    assert!((out.answers["sev"].as_score().expect("score") - 1.85).abs() < 1e-6);
    assert_eq!(
        out.answers["sev"].legend.as_ref().expect("legend")["2"],
        "high"
    );

    let captured = server.captured();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].path, "/openrouter");
    assert_eq!(
        captured[0].headers.get("authorization").map(String::as_str),
        Some("Bearer or-test-key-123456")
    );
    let sent: Value = serde_json::from_str(&captured[0].body).expect("json body");
    assert_eq!(sent["state"], "503 outage");
    assert_eq!(
        sent["questions"]["team"]["criteria"],
        json!({ "infra": "", "billing": "" })
    );
    assert_eq!(
        sent["questions"]["sev"]["criteria"],
        json!(["low", "med", "high"])
    );
}

#[test]
fn gemini_multimodal_routing_usage_and_block_reason() {
    let server = MockServer::start(2, |req| {
        let payload: Value = serde_json::from_str(&req.body).expect("json");
        if payload["input"].is_array() {
            MockReply::ok_json(json!({
                "answers": {
                    "blank": { "type": "noul", "noul": 0.04, "confidence": 0.96 }
                },
                "usage": { "total_input_tokens": 320 }
            }))
        } else {
            MockReply::ok_json(json!({
                "prompt_feedback": {
                    "block_reason": "SAFETY",
                    "block_reason_message": "policy"
                }
            }))
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let img_path = tmp.path().join("shot.png");
    std::fs::write(&img_path, sample_png_bytes()).expect("write png");

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(Provider::Gemini, SecretString::new("gm-test-key-123456"));

    let mut q = BTreeMap::new();
    q.insert("blank".to_owned(), Question::noul("Is it blank?"));
    let req = DecisionRequest {
        text: "Check screenshot".to_owned(),
        media_paths: vec![img_path],
        questions: q,
        ..Default::default()
    };

    let out = client.decide(&req);
    assert!(out.ok);
    assert_eq!(out.provider, Provider::Gemini);
    assert_eq!(out.model, "gemini-decision-1");
    assert_eq!(out.input_tokens, Some(320));
    assert_eq!(out.answers["blank"].as_bool(), Some(false));
    assert!((out.answers["blank"].confidence - 0.96).abs() < 1e-6);

    let mut q2 = BTreeMap::new();
    q2.insert("q".to_owned(), Question::noul("ok?"));
    let blocked = client.decide(&DecisionRequest {
        text: "test".to_owned(),
        provider: Some(Provider::Gemini),
        questions: q2,
        ..Default::default()
    });
    assert!(!blocked.ok);
    assert!(blocked.error.as_deref().unwrap_or("").contains("SAFETY"));

    let captured = server.captured();
    assert_eq!(captured[0].path, "/gemini");
    assert_eq!(
        captured[0]
            .headers
            .get("x-goog-api-key")
            .map(String::as_str),
        Some("gm-test-key-123456")
    );
    let sent: Value = serde_json::from_str(&captured[0].body).expect("json");
    assert_eq!(
        sent["input"][0],
        json!({ "type": "text", "text": "Check screenshot" })
    );
    assert_eq!(sent["input"][1]["type"], "image");
    assert_eq!(sent["input"][1]["mime_type"], "image/png");
}

#[test]
fn secret_redaction_in_http_error_responses() {
    let secret = "sk-or-v1-supersecretkeyvalue12345";
    let secret_clone = secret.to_owned();
    let server = MockServer::start(1, move |_req| {
        MockReply::status_json(
            401,
            json!({ "error": { "message": format!("invalid bearer {secret_clone}") } }),
        )
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(secret));

    let mut q = BTreeMap::new();
    q.insert("q1".to_owned(), Question::noul("Yes or no?"));
    let res = client.decide(&DecisionRequest {
        text: "hello".to_owned(),
        questions: q,
        ..Default::default()
    });

    assert!(!res.ok);
    let err = res.error.as_deref().unwrap_or("");
    assert_eq!(err, "provider rejected credentials");
    assert!(
        !err.contains("401"),
        "status code must not be interpolated: {err}"
    );
    assert!(!err.contains(secret));
    assert!(!err.contains(&secret[..8]));
    assert!(!err.contains(&secret[secret.len() - 8..]));
    assert!(!err.contains("invalid bearer"));
}

#[test]
fn rerank_engram_preserves_pinned_ranks_in_single_batch_and_filters() {
    let server = MockServer::start(1, |req| {
        let payload: Value = serde_json::from_str(&req.body).expect("json");
        let q_keys: Vec<&str> = payload["questions"]
            .as_object()
            .expect("questions")
            .keys()
            .map(String::as_str)
            .collect();
        // INV-pinned (pinned=true) and INV-wal (kind="invariant") are both protected;
        // only DEC-web-1, DEC-web-2, and F-lease are sent as candidates.
        assert_eq!(q_keys, vec!["m_0", "m_1", "m_2"]);
        MockReply::ok_json(json!({
            "model": "test-free",
            "answers": {
                "m_0": { "type": "score", "score": 0.1, "probabilities": { "0": 0.9, "1": 0.1 }, "confidence": 0.9 },
                "m_1": { "type": "score", "score": 0.2, "probabilities": { "0": 0.8, "1": 0.2 }, "confidence": 0.8 },
                "m_2": { "type": "score", "score": 2.4, "probabilities": { "2": 0.6, "3": 0.4 }, "confidence": 0.6 }
            },
            "usage": { "input_tokens": 200, "cost": 0 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    let boot = sample_boot_packet();
    let res = rerank_engram(
        &client,
        &boot,
        "Fix SQLite WAL locking and Rust lease replay",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("rerank");

    assert_eq!(server.captured().len(), 1);
    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered result");
    };
    assert!(ok);
    assert!(!stats.fallback_used);
    assert_eq!(stats.pinned, 2);
    assert_eq!(stats.kept, 3);
    assert_eq!(stats.dropped, 2);
    assert!(stats.est_tokens_saved > 0);

    let kept_ids: Vec<&str> = packet["data"]["hot"]
        .as_array()
        .expect("hot")
        .iter()
        .map(|item| item["id"].as_str().expect("id"))
        .collect();
    assert_eq!(kept_ids, vec!["INV-pinned", "INV-wal", "F-lease"]);
    assert_eq!(packet["data"]["ready"], boot["data"]["ready"]);
    assert_eq!(
        packet["data"]["latestHandoff"],
        boot["data"]["latestHandoff"]
    );
}

#[test]
fn rerank_engram_fails_open_on_real_http_timeout() {
    let server = MockServer::start(1, |_req| MockReply {
        status: 200,
        body: "{}".to_owned(),
        delay: Duration::from_millis(400),
    });

    let cfg = Config {
        timeout_ms: 100,
        ..Config::default()
    };
    let client = Client::new(cfg)
        .expect("client")
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    let boot = sample_boot_packet();
    let res = rerank_engram(
        &client,
        &boot,
        "Fix SQLite WAL locking",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("rerank fail-open");

    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered fallback");
    };
    assert!(ok);
    assert!(stats.fallback_used);
    assert_eq!(stats.dropped, 0);
    assert_eq!(packet, boot);
    assert!(stats.error.as_deref().unwrap_or("").contains("timed out"));
}

#[test]
fn rerank_engram_dry_run_makes_zero_http_calls() {
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            "http://127.0.0.1:1/unreachable",
            "http://127.0.0.1:1/unreachable",
        );

    let res = rerank_engram(
        &client,
        &sample_boot_packet(),
        "Fix WAL",
        10,
        1.0,
        &WorkflowOptions {
            dry_run: true,
            ..WorkflowOptions::default()
        },
    )
    .expect("dry run");

    let RerankResult::DryRun {
        ok, dry_run, stats, ..
    } = res
    else {
        panic!("expected dry run");
    };
    assert!(ok);
    assert!(dry_run);
    assert_eq!(stats.pinned, 2);
    assert_eq!(stats.question_count, 3);
}

#[test]
fn triage_review_and_check_ui_workflows() {
    let server = MockServer::start(3, |req| {
        let payload: Value = serde_json::from_str(&req.body).expect("json");
        let q = payload["questions"].as_object().expect("questions");
        let ans = if q.contains_key("worth_remembering") {
            json!({
                "worth_remembering": { "type": "noul", "noul": 0.95 },
                "kind": { "type": "choice", "choice": "invariant", "probabilities": { "invariant": 0.9, "noise": 0.1 }, "confidence": 0.9 },
                "secret_risk": { "type": "noul", "noul": 0.02 }
            })
        } else if q.contains_key("risk_level") {
            json!({
                "risk_level": { "type": "score", "score": 2.4, "probabilities": { "2": 0.6, "3": 0.4 }, "confidence": 0.6 },
                "touches_security_or_data_safety": { "type": "noul", "noul": 0.88 },
                "review_tier": { "type": "choice", "choice": "deep_cross_model", "probabilities": { "deep_cross_model": 0.85, "fast": 0.15 }, "confidence": 0.85 }
            })
        } else {
            json!({
                "blank_or_crashed": { "type": "noul", "noul": 0.02, "confidence": 0.98 },
                "clipped_or_overlapping_text": { "type": "noul", "noul": 0.87, "confidence": 0.87 },
                "broken_layout_or_theme": { "type": "noul", "noul": 0.05, "confidence": 0.95 },
                "has_header": { "type": "noul", "noul": 0.94, "confidence": 0.94 }
            })
        };
        MockReply::ok_json(json!({ "answers": ans, "usage": { "input_tokens": 50, "cost": 0 } }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        )
        .with_api_key(Provider::Gemini, SecretString::new("gm-test-key-123456"));

    let tri = triage_memory(
        &client,
        "SidecarKeeper invariant",
        &WorkflowOptions::default(),
    )
    .expect("triage");
    assert!(tri.ok);
    assert_eq!(tri.answers["worth_remembering"].as_bool(), Some(true));
    assert_eq!(tri.answers["kind"].as_str(), Some("invariant"));
    assert_eq!(tri.answers["secret_risk"].as_bool(), Some(false));

    let rev = review_risk(
        &client,
        "ALTER TABLE ledger ADD COLUMN x",
        &WorkflowOptions::default(),
    )
    .expect("review");
    assert!(rev.response.ok);
    assert!(!rev.truncated);
    assert_eq!(
        rev.response.answers["review_tier"].as_str(),
        Some("deep_cross_model")
    );

    let tmp = TempDir::new().expect("tempdir");
    let img = tmp.path().join("ui.png");
    std::fs::write(&img, sample_png_bytes()).expect("write png");
    let mut custom = BTreeMap::new();
    custom.insert("has_header".to_owned(), "Is a header visible?".to_owned());
    let ui = check_ui(&client, &img, Some(&custom), &WorkflowOptions::default()).expect("check_ui");
    assert_eq!(ui.response.provider, Provider::Gemini);
    assert!(!ui.passed);
    assert_eq!(ui.defects_detected, vec!["clipped_or_overlapping_text"]);
    assert_eq!(ui.response.answers["has_header"].as_bool(), Some(true));
}

#[test]
fn decide_binary_dry_run_and_bad_config_refusal() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");

    let boot_path = tmp.path().join("boot.json");
    std::fs::write(&boot_path, sample_boot_packet().to_string()).expect("write boot");

    let output = std::process::Command::new(&bin)
        .args([
            "--compact",
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Fix SQLite WAL",
            "--dry-run",
        ])
        .output()
        .expect("run decide");
    assert!(output.status.success());
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("parse stdout");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["stats"]["question_count"], 3);

    let bad_cfg = tmp.path().join("bad.json");
    std::fs::write(&bad_cfg, r#"{"secrets_file":"/tmp/anthropic.env"}"#).expect("write");
    let bad_out = std::process::Command::new(&bin)
        .args([
            "--config",
            bad_cfg.to_str().expect("utf8"),
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Fix SQLite WAL",
            "--dry-run",
        ])
        .output()
        .expect("run decide bad config");
    assert!(!bad_out.status.success());
    assert!(
        bad_out.stdout.is_empty(),
        "fail-closed error must emit zero stdout"
    );
    let bad_json: Value =
        serde_json::from_slice(&bad_out.stderr).expect("parse err json on stderr");
    assert_eq!(bad_json["ok"], false);
    assert!(
        bad_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("anthropic.env")
    );
}

#[test]
fn rerank_incomplete_answer_fails_open_and_empty_candidates_skips_http() {
    let server = MockServer::start(1, |_req| {
        MockReply::ok_json(json!({
            "model": "test-free",
            "answers": {
                "m_0": { "type": "score", "score": 2.9, "probabilities": { "3": 0.9 }, "confidence": 0.9 }
            },
            "usage": { "input_tokens": 100, "cost": 0 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    let boot = sample_boot_packet();
    let incomplete = rerank_engram(
        &client,
        &boot,
        "Fix WAL",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("incomplete fallback");
    let RerankResult::Filtered { ok, packet, stats } = incomplete else {
        panic!("expected filtered");
    };
    assert!(ok);
    assert!(stats.fallback_used);
    assert_eq!(packet, boot);
    assert!(
        stats
            .error
            .as_deref()
            .unwrap_or("")
            .contains("missing answer m_1")
    );

    let pinned_only = json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [{ "id": "INV-1", "kind": "invariant", "pinned": true, "text": "keep" }]
        }
    });
    let empty_res = rerank_engram(
        &client,
        &pinned_only,
        "Fix WAL",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("empty candidates");
    let RerankResult::Filtered { stats, .. } = empty_res else {
        panic!("expected filtered");
    };
    assert!(!stats.fallback_used);
    assert_eq!(stats.candidates, 0);
    assert_eq!(stats.pinned, 1);
    assert_eq!(server.captured().len(), 1);
}

#[test]
fn review_risk_truncates_oversized_diffs_and_media_rejects_invalid_files() {
    let server = MockServer::start(1, |req| {
        let payload: Value = serde_json::from_str(&req.body).expect("json");
        assert_eq!(
            payload["state"].as_str().expect("state").chars().count(),
            64_000
        );
        MockReply::ok_json(json!({
            "answers": {
                "risk_level": { "type": "score", "score": 1.0, "probabilities": { "1": 1.0 }, "confidence": 1.0 },
                "touches_security_or_data_safety": { "type": "noul", "noul": 0.1 },
                "review_tier": { "type": "choice", "choice": "fast", "probabilities": { "fast": 1.0 }, "confidence": 1.0 }
            },
            "usage": { "input_tokens": 900, "cost": 0 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    let big_diff = "a".repeat(70_000);
    let rev = review_risk(&client, &big_diff, &WorkflowOptions::default()).expect("review");
    assert!(rev.response.ok);
    assert!(rev.truncated);

    let tmp = TempDir::new().expect("tempdir");
    let empty_png = tmp.path().join("empty.png");
    std::fs::write(&empty_png, b"").expect("write");
    assert!(engram_reflex::build_media_block(&empty_png).is_err());

    let unknown_ext = tmp.path().join("blob.bin");
    std::fs::write(&unknown_ext, b"abc").expect("write");
    assert!(engram_reflex::build_media_block(&unknown_ext).is_err());
}

fn heavy_noise_boot_packet() -> Value {
    let mut hot = Vec::with_capacity(106);
    for idx in 0..100 {
        hot.push(json!({
            "id": format!("DEC-noise-{idx:03}"),
            "kind": "decision",
            "heat": 500 - idx,
            "title": format!("Noise item {idx}"),
            "text": format!("Unrelated theme spacing tweak #{idx}\n[tags: ui, themes]")
        }));
    }
    hot.extend([
        json!({
            "id": "DEC-sec-arr",
            "kind": "decision",
            "heat": 10,
            "tags": ["  Security  ", "ops"],
            "text": "Opaque unrelated constraint A"
        }),
        json!({
            "id": "DEC-ds-arr",
            "kind": "decision",
            "heat": 9,
            "tags": ["data-safety"],
            "text": "Opaque unrelated constraint B"
        }),
        json!({
            "id": "DEC-inv-arr",
            "kind": "decision",
            "heat": 8,
            "tags": ["INVARIANT"],
            "text": "Opaque unrelated constraint C"
        }),
        json!({
            "id": "DEC-sec-footer",
            "kind": "decision",
            "heat": 7,
            "text": "Opaque unrelated constraint D\n[tags: navo, security, windows]"
        }),
        json!({
            "id": "DEC-ds-footer",
            "kind": "decision",
            "heat": 6,
            "text": "Opaque unrelated constraint E\n[tags: ntfs, DATA-SAFETY]"
        }),
        json!({
            "id": "INV-unpinned",
            "kind": "invariant",
            "heat": 5,
            "text": "Opaque unrelated constraint F without tags"
        }),
    ]);

    json!({
        "v": 1,
        "ok": true,
        "data": {
            "snapshot": "heavy-noise",
            "hot": hot
        }
    })
}

#[test]
fn rerank_engram_protects_safety_tags_and_invariants_under_heavy_noise() {
    let boot = heavy_noise_boot_packet();

    let server = MockServer::start(1, |req| {
        let payload: Value = serde_json::from_str(&req.body).expect("json");
        let q_map = payload["questions"].as_object().expect("questions");
        let mut answers = serde_json::Map::new();
        for key in q_map.keys() {
            answers.insert(
                key.clone(),
                json!({
                    "type": "score",
                    "score": 0.0,
                    "probabilities": { "0": 1.0 },
                    "confidence": 1.0
                }),
            );
        }
        MockReply::ok_json(json!({
            "model": "test-free",
            "answers": Value::Object(answers),
            "usage": { "input_tokens": 500, "cost": 0 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    // Aggressive pruning: top_k = 2 (far below 30% and below protected count 6), min_score = 2.0
    let res = rerank_engram(
        &client,
        &boot,
        "Adjust button padding in navbar",
        2,
        2.0,
        &WorkflowOptions::default(),
    )
    .expect("rerank");

    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered result");
    };
    assert!(ok);
    assert!(!stats.fallback_used);
    assert_eq!(stats.total_hot, 106);
    assert_eq!(stats.pinned, 6);
    assert_eq!(stats.candidates, 100);
    assert_eq!(stats.kept, 6);
    assert_eq!(stats.dropped, 100);

    let kept_ids: Vec<&str> = packet["data"]["hot"]
        .as_array()
        .expect("hot")
        .iter()
        .map(|item| item["id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        kept_ids,
        vec![
            "DEC-sec-arr",
            "DEC-ds-arr",
            "DEC-inv-arr",
            "DEC-sec-footer",
            "DEC-ds-footer",
            "INV-unpinned",
        ]
    );
}

#[test]
fn rerank_engram_fails_closed_on_invalid_envelopes() {
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            "http://127.0.0.1:1/unreachable",
            "http://127.0.0.1:1/unreachable",
        );

    let bad_envelopes = [
        ("v=2", json!({ "v": 2, "ok": true, "data": { "hot": [] } })),
        (
            "v=99",
            json!({ "v": 99, "ok": true, "data": { "hot": [] } }),
        ),
        (
            "v=str",
            json!({ "v": "1", "ok": true, "data": { "hot": [] } }),
        ),
        ("missing v", json!({ "ok": true, "data": { "hot": [] } })),
        (
            "ok=false",
            json!({ "v": 1, "ok": false, "data": { "hot": [] } }),
        ),
        ("missing ok", json!({ "v": 1, "data": { "hot": [] } })),
        ("missing data", json!({ "v": 1, "ok": true, "hot": [] })),
        (
            "non-object hot item",
            json!({ "v": 1, "ok": true, "data": { "hot": ["not-an-object"] } }),
        ),
        (
            "mixed non-object hot item",
            json!({ "v": 1, "ok": true, "data": { "hot": [{ "id": "DEC-1", "text": "ok" }, 42] } }),
        ),
    ];

    for (label, envelope) in bad_envelopes {
        let res = rerank_engram(
            &client,
            &envelope,
            "Fix bug",
            5,
            1.0,
            &WorkflowOptions {
                dry_run: true,
                ..WorkflowOptions::default()
            },
        );
        assert!(res.is_err(), "expected Err for invalid envelope: {label}");
    }
}

#[test]
fn decide_binary_rerank_fails_closed_with_zero_stdout_on_invalid_envelopes() {
    use std::process::{Command, Stdio};

    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let cases = [
        r#"{"v":2,"ok":true,"data":{"hot":[]}}"#,
        r#"{"v":99,"ok":true,"data":{"hot":[]}}"#,
        r#"{"ok":true,"data":{"hot":[]}}"#,
        r#"{"v":1,"ok":false,"data":{"hot":[]}}"#,
        r#"{"v":1,"ok":true,"data":{"hot":[123]}}"#,
    ];

    for payload in cases {
        let mut child = Command::new(&bin)
            .args([
                "--compact",
                "rerank-engram",
                "--boot-json",
                "-",
                "--task",
                "Fix bug",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn decide");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(payload.as_bytes())
            .expect("write stdin");
        let out = child.wait_with_output().expect("wait decide");
        assert!(
            !out.status.success(),
            "expected non-zero exit for payload {payload}"
        );
        assert!(
            out.stdout.is_empty(),
            "expected zero stdout for payload {payload}, got: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            !out.stderr.is_empty(),
            "expected diagnostic on stderr for payload {payload}"
        );
    }
}

#[test]
fn decide_binary_emits_stderr_warning_when_protected_exceed_top_k() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let boot_path = tmp.path().join("protected-heavy.json");
    let boot = json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [
                { "id": "INV-1", "kind": "invariant", "text": "inv 1" },
                { "id": "DEC-sec", "kind": "decision", "text": "sec\n[tags: security]" },
                { "id": "DEC-ds", "kind": "decision", "tags": ["data-safety"], "text": "ds" }
            ]
        }
    });
    std::fs::write(&boot_path, boot.to_string()).expect("write boot");

    let output = std::process::Command::new(&bin)
        .args([
            "--compact",
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Fix bug",
            "--top-k",
            "1",
        ])
        .output()
        .expect("run decide");

    assert!(output.status.success());
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("parse stdout");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["stats"]["kept"], 3);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("protected memories") && stderr.contains("top_k"),
        "expected stderr budget warning, got: {stderr:?}"
    );
}

#[test]
fn decide_binary_non_rerank_commands_preserve_stdout_error_envelope() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let bad_cfg = tmp.path().join("bad.json");
    std::fs::write(&bad_cfg, r#"{"secrets_file":"/tmp/anthropic.env"}"#).expect("write");

    let ask_out = std::process::Command::new(&bin)
        .args([
            "--compact",
            "--config",
            bad_cfg.to_str().expect("utf8"),
            "ask",
            "--input",
            "hello",
            "--noul",
            "q=Is ok?",
        ])
        .output()
        .expect("run decide ask bad config");
    assert!(!ask_out.status.success());
    let ask_json: Value =
        serde_json::from_slice(&ask_out.stdout).expect("ask error json on stdout");
    assert_eq!(ask_json["ok"], false);
    assert!(
        ask_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("anthropic.env")
    );

    let review_out = std::process::Command::new(&bin)
        .args(["--compact", "review-risk"])
        .output()
        .expect("run decide review-risk without input");
    assert!(!review_out.status.success());
    let review_json: Value =
        serde_json::from_slice(&review_out.stdout).expect("review-risk error json on stdout");
    assert_eq!(review_json["ok"], false);
    assert!(
        review_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("--input or --repo")
    );
}

fn assert_zero_tcp_connections(listener: &TcpListener) {
    listener
        .set_nonblocking(true)
        .expect("set nonblocking listener");
    match listener.accept() {
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("unexpected outbound HTTP connection made during zero-egress mode"),
        Err(err) => panic!("unexpected listener accept error: {err}"),
    }
}

#[test]
fn secret_expand_tilde_falls_back_to_windows_userprofile() {
    let win_profile = r"C:\Users\admin";
    let expanded = expand_tilde_with_env("~/.config/decide/config.json", |var| match var {
        "USERPROFILE" => Some(win_profile.to_owned()),
        _ => None,
    });
    assert_eq!(
        expanded,
        PathBuf::from(win_profile).join(".config/decide/config.json")
    );

    let bare = expand_tilde_with_env("~", |var| match var {
        "HOME" => Some("   ".to_owned()),
        "USERPROFILE" => Some(win_profile.to_owned()),
        _ => None,
    });
    assert_eq!(bare, PathBuf::from(win_profile));

    let backslash = expand_tilde_with_env(r"~\secrets\ai-keys.env", |var| match var {
        "USERPROFILE" => Some(win_profile.to_owned()),
        _ => None,
    });
    assert_eq!(
        backslash,
        PathBuf::from(win_profile).join(r"secrets\ai-keys.env")
    );

    let prefers_home = expand_tilde_with_env("~/cfg.json", |var| match var {
        "HOME" => Some("/home/admin".to_owned()),
        "USERPROFILE" => Some(win_profile.to_owned()),
        _ => None,
    });
    assert_eq!(prefers_home, PathBuf::from("/home/admin/cfg.json"));

    // Verify load_api_key_with_env resolves ~/secrets via USERPROFILE when HOME is unset.
    let tmp = TempDir::new().expect("tempdir");
    let secrets_dir = tmp.path().join(".config/secrets");
    std::fs::create_dir_all(&secrets_dir).expect("mkdir");
    std::fs::write(
        secrets_dir.join("ai-keys.env"),
        "OPENROUTER_API_KEY=win-profile-key-42\n",
    )
    .expect("write env");

    let profile_dir = tmp.path().to_str().expect("utf8").to_owned();
    let loaded = load_api_key_with_env(
        Provider::OpenRouter,
        "~/.config/secrets/ai-keys.env",
        move |var| match var {
            "USERPROFILE" => Some(profile_dir.clone()),
            _ => None,
        },
    )
    .expect("load via USERPROFILE");
    assert_eq!(loaded.expose(), "win-profile-key-42");
}

#[test]
fn config_base_url_and_offline_env_overrides_and_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg_path = tmp.path().join("config.json");
    // Custom non-OpenRouter gateway requires explicit opt-in (`allow_custom_base_url: true`).
    std::fs::write(
        &cfg_path,
        r#"{"base_url":"https://gw.corp.example/v1/decisions","allow_custom_base_url":true,"offline":false}"#,
    )
    .expect("write config");

    let loaded = Config::load_with_env(Some(&cfg_path), |_| None).expect("load config");
    assert_eq!(
        loaded.base_url.as_deref(),
        Some("https://gw.corp.example/v1/decisions")
    );
    assert!(loaded.allow_custom_base_url);
    assert!(!loaded.offline);

    let client = Client::new(loaded).expect("client from config");
    assert_eq!(
        client.openrouter_url(),
        "https://gw.corp.example/v1/decisions"
    );

    // DECIDE_BASE_URL overrides config.json base_url; DECIDE_OFFLINE / ENGRAM_RERANK_OFFLINE force offline.
    let env_overridden = Config::load_with_env(Some(&cfg_path), |var| match var {
        v if v == DECIDE_BASE_URL_ENV => Some("http://127.0.0.1:8080/decisions".to_owned()),
        v if v == DECIDE_ALLOW_CUSTOM_BASE_URL_ENV => Some("1".to_owned()),
        v if v == DECIDE_OFFLINE_ENV => Some("1".to_owned()),
        _ => None,
    })
    .expect("env override");
    assert_eq!(
        env_overridden.base_url.as_deref(),
        Some("http://127.0.0.1:8080/decisions")
    );
    assert!(env_overridden.offline);

    let alias_offline = Config::load_with_env(Some(&cfg_path), |var| match var {
        v if v == ENGRAM_RERANK_OFFLINE_ENV => Some("true".to_owned()),
        _ => None,
    })
    .expect("alias offline");
    assert!(alias_offline.offline);

    // Default policy rejects untrusted hosts and plaintext HTTP.
    assert!(validate_base_url("https://openrouter.ai/api/alpha/decisions").is_ok());
    assert!(validate_base_url("https://evil.example/v1").is_err());
    assert!(validate_base_url("http://127.0.0.1:8080/v1").is_err());
    assert!(validate_base_url("ftp://bad.example/v1").is_err());
    assert!(validate_base_url("   ").is_err());
    assert!(validate_base_url("https://").is_err());
    assert!(validate_base_url_with_policy("http://evil.example/v1", true).is_err());
    assert!(validate_base_url_with_policy("http://127.0.0.1:8080/v1", true).is_ok());
    assert!(
        Config::load_with_env(Some(&cfg_path), |var| {
            (var == DECIDE_BASE_URL_ENV).then(|| "file:///etc/passwd".to_owned())
        })
        .is_err()
    );
}

#[test]
fn find_no_egress_sentinel_walks_to_git_root_and_respects_boundaries() {
    let tmp = TempDir::new().expect("tempdir");
    let outer = tmp.path().join("outer");
    let nested = outer.join("crates/sub");
    std::fs::create_dir_all(outer.join(".git")).expect("outer .git");
    std::fs::create_dir_all(outer.join(".engram")).expect("outer .engram");
    std::fs::write(outer.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(&nested).expect("nested");

    let found = find_no_egress_sentinel(&nested).expect("must find ancestor sentinel");
    assert!(found.ends_with(".engram/no-egress"));

    // Separate child git repo without its own sentinel must stop at its own .git root.
    let child_repo = outer.join("independent-repo");
    let child_sub = child_repo.join("src");
    std::fs::create_dir_all(child_repo.join(".git")).expect("child .git");
    std::fs::create_dir_all(&child_sub).expect("child src");
    assert!(find_no_egress_sentinel(&child_sub).is_none());
}

#[test]
fn offline_client_makes_zero_http_calls_and_preserves_fail_closed_envelope() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let addr = listener.local_addr().expect("addr");
    let endpoint = format!("http://{addr}/decisions");

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(&endpoint, &endpoint)
        .with_api_key(Provider::OpenRouter, SecretString::new("or-secret-key-999"))
        .with_offline_reason("offline mode enabled via test");

    let boot = sample_boot_packet();
    let res = rerank_engram(
        &client,
        &boot,
        "Fix WAL locking",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("offline rerank pass-through");

    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered pass-through");
    };
    assert!(ok);
    assert_eq!(packet, boot);
    assert!(stats.fallback_used);
    assert!(stats.offline);
    assert_eq!(stats.dropped, 0);
    assert_eq!(stats.kept, stats.total_hot);
    assert!(
        stats
            .error
            .as_deref()
            .unwrap_or("")
            .contains("offline mode")
    );

    // Fail-closed envelope invariants still hold in offline mode.
    let bad_env = json!({ "v": 2, "ok": true, "data": { "hot": [] } });
    assert!(
        rerank_engram(
            &client,
            &bad_env,
            "Fix WAL",
            5,
            1.0,
            &WorkflowOptions::default()
        )
        .is_err()
    );

    // Direct Client::decide also refuses outbound HTTP cleanly.
    let mut q = BTreeMap::new();
    q.insert("safe".to_owned(), Question::noul("Safe?"));
    let dec = client.decide(&DecisionRequest {
        text: "proprietary code".to_owned(),
        questions: q,
        ..Default::default()
    });
    assert!(!dec.ok);
    assert!(dec.offline);
    assert!(dec.error.as_deref().unwrap_or("").contains("offline mode"));

    assert_zero_tcp_connections(&listener);
}

#[test]
fn decide_binary_offline_flag_and_env_block_egress() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let boot = sample_boot_packet();
    let boot_path = tmp.path().join("boot.json");
    std::fs::write(&boot_path, boot.to_string()).expect("write boot");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write empty cfg");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let gw_url = format!(
        "http://{}/v1/decisions",
        listener.local_addr().expect("addr")
    );

    let cfg_str = empty_cfg.to_str().expect("utf8");
    let boot_str = boot_path.to_str().expect("utf8");

    // 1. --offline flag with API key and DECIDE_BASE_URL set -> zero HTTP calls.
    let flag_out = std::process::Command::new(&bin)
        .env("OPENROUTER_API_KEY", "or-live-key-should-not-be-used")
        .env(DECIDE_BASE_URL_ENV, &gw_url)
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(tmp.path())
        .args([
            "--compact",
            "--config",
            cfg_str,
            "--offline",
            "rerank-engram",
            "--boot-json",
            boot_str,
            "--task",
            "Fix WAL",
        ])
        .output()
        .expect("run decide --offline");
    assert!(flag_out.status.success());
    let flag_json: Value = serde_json::from_slice(&flag_out.stdout).expect("parse flag json");
    assert_eq!(flag_json["ok"], true);
    assert_eq!(flag_json["packet"], boot);
    assert_eq!(flag_json["stats"]["fallback_used"], true);
    assert_eq!(flag_json["stats"]["offline"], true);

    // 2. DECIDE_OFFLINE=1 and ENGRAM_RERANK_OFFLINE=1 envs -> zero HTTP calls.
    for env_key in [DECIDE_OFFLINE_ENV, ENGRAM_RERANK_OFFLINE_ENV] {
        let env_out = std::process::Command::new(&bin)
            .env("OPENROUTER_API_KEY", "or-live-key-should-not-be-used")
            .env(DECIDE_BASE_URL_ENV, &gw_url)
            .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
            .env_remove(DECIDE_OFFLINE_ENV)
            .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
            .env(env_key, "1")
            .current_dir(tmp.path())
            .args([
                "--compact",
                "--config",
                cfg_str,
                "rerank-engram",
                "--boot-json",
                boot_str,
                "--task",
                "Fix WAL",
            ])
            .output()
            .expect("run decide offline env");
        assert!(env_out.status.success());
        let env_json: Value = serde_json::from_slice(&env_out.stdout).expect("parse env json");
        assert_eq!(env_json["stats"]["fallback_used"], true);
        assert_eq!(env_json["stats"]["offline"], true);
    }

    assert_zero_tcp_connections(&listener);
}

#[test]
fn decide_binary_no_egress_sentinel_and_offline_fail_closed() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let boot = sample_boot_packet();
    let boot_path = tmp.path().join("boot.json");
    std::fs::write(&boot_path, boot.to_string()).expect("write boot");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write empty cfg");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let gw_url = format!(
        "http://{}/v1/decisions",
        listener.local_addr().expect("addr")
    );

    let cfg_str = empty_cfg.to_str().expect("utf8");
    let boot_str = boot_path.to_str().expect("utf8");

    // Per-repo .engram/no-egress sentinel in ancestor git root blocks both rerank & ask.
    let work_repo = tmp.path().join("corp-repo");
    let work_sub = work_repo.join("services/billing");
    std::fs::create_dir_all(work_repo.join(".git")).expect("mkdir .git");
    std::fs::create_dir_all(work_repo.join(".engram")).expect("mkdir .engram");
    std::fs::write(work_repo.join(".engram/no-egress"), "").expect("write sentinel");
    std::fs::create_dir_all(&work_sub).expect("mkdir sub");

    let sentinel_rr = std::process::Command::new(&bin)
        .env("OPENROUTER_API_KEY", "or-live-key-should-not-be-used")
        .env(DECIDE_BASE_URL_ENV, &gw_url)
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(&work_sub)
        .args([
            "--compact",
            "--config",
            cfg_str,
            "rerank-engram",
            "--boot-json",
            boot_str,
            "--task",
            "Fix billing bug",
        ])
        .output()
        .expect("run decide in sentinel repo");
    assert!(sentinel_rr.status.success());
    let srr_json: Value = serde_json::from_slice(&sentinel_rr.stdout).expect("parse sentinel json");
    assert_eq!(srr_json["ok"], true);
    assert_eq!(srr_json["packet"], boot);
    assert_eq!(srr_json["stats"]["fallback_used"], true);
    assert_eq!(srr_json["stats"]["offline"], true);
    assert!(
        srr_json["stats"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("no-egress")
    );

    let sentinel_ask = std::process::Command::new(&bin)
        .env("OPENROUTER_API_KEY", "or-live-key-should-not-be-used")
        .env(DECIDE_BASE_URL_ENV, &gw_url)
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(&work_sub)
        .args([
            "--compact",
            "--config",
            cfg_str,
            "ask",
            "--input",
            "proprietary work snippet",
            "--noul",
            "ok=Is this safe?",
        ])
        .output()
        .expect("run decide ask in sentinel repo");
    assert!(!sentinel_ask.status.success());
    let ask_json: Value = serde_json::from_slice(&sentinel_ask.stdout).expect("parse ask json");
    assert_eq!(ask_json["ok"], false);
    assert_eq!(ask_json["offline"], true);
    assert!(
        ask_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("no-egress")
    );

    assert_zero_tcp_connections(&listener);
}

#[test]
fn decide_binary_offline_invalid_envelope_still_fails_closed() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write empty cfg");
    let bad_boot_path = tmp.path().join("bad-boot.json");
    std::fs::write(&bad_boot_path, r#"{"v":1,"ok":false,"data":{"hot":[]}}"#).expect("write bad");

    let bad_offline = std::process::Command::new(&bin)
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(tmp.path())
        .args([
            "--compact",
            "--config",
            empty_cfg.to_str().expect("utf8"),
            "--offline",
            "rerank-engram",
            "--boot-json",
            bad_boot_path.to_str().expect("utf8"),
            "--task",
            "Fix bug",
        ])
        .output()
        .expect("run decide --offline bad envelope");
    assert!(!bad_offline.status.success());
    assert!(bad_offline.stdout.is_empty());
    let bad_err: Value = serde_json::from_slice(&bad_offline.stderr).expect("parse stderr json");
    assert_eq!(bad_err["ok"], false);
}

#[test]
fn decide_binary_routes_to_custom_decide_base_url_gateway() {
    let server = MockServer::start(1, |_req| {
        MockReply::ok_json(json!({
            "model": "corp/decider-internal",
            "answers": {
                "ready": { "type": "noul", "noul": 0.91, "confidence": 0.91 }
            },
            "usage": { "input_tokens": 42, "cost": 0.0 }
        }))
    });

    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    // Isolate from any outer .git / .engram directory by making tmp its own git root.
    std::fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write cfg");

    let output = std::process::Command::new(&bin)
        .env(DECIDE_CUSTOM_API_KEY_ENV, "corp-gw-token-123456")
        .env(DECIDE_BASE_URL_ENV, server.url("/corp/v1/decisions"))
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(tmp.path())
        .args([
            "--compact",
            "--config",
            empty_cfg.to_str().expect("utf8"),
            "ask",
            "--input",
            "deployment checklist complete",
            "--noul",
            "ready=Ready to deploy?",
        ])
        .output()
        .expect("run decide against custom gateway");

    assert!(
        output.status.success(),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("parse stdout");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["model"], "corp/decider-internal");
    assert_eq!(parsed["answers"]["ready"]["value"], true);

    let captured = server.captured();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].path, "/corp/v1/decisions");
    assert_eq!(
        captured[0].headers.get("authorization").map(String::as_str),
        Some("Bearer corp-gw-token-123456")
    );
}
