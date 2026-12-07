use super::*;

#[test]
fn parses_kv_and_list_question_flags() {
    let (qid, prompt) = parse_kv_flag("urgent=Is this urgent?", "--noul").expect("noul");
    assert_eq!(qid, "urgent");
    assert_eq!(prompt, "Is this urgent?");
    assert!(parse_kv_flag("missing_equals", "--noul").is_err());

    let (cqid, opts, cprompt) =
        parse_list_question("team=infra, billing:Which team?", "--choice").expect("choice");
    assert_eq!(cqid, "team");
    assert_eq!(opts, vec!["infra", "billing"]);
    assert_eq!(cprompt, "Which team?");
    assert!(parse_list_question("team=onlyone:Which team?", "--choice").is_err());
}

#[test]
fn builds_ask_questions_combining_json_and_shorthand_flags() {
    let raw_json = r#"{"q0":{"type":"noul","instructions":"Base?"}}"#;
    let questions = build_ask_questions(
        Some(raw_json),
        &["q1=Flag noul?".to_owned()],
        &["q2=a,b:Choose?".to_owned()],
        &["q3=low,high:Rate?".to_owned()],
    )
    .expect("questions");
    assert_eq!(questions.len(), 4);
    assert!(matches!(questions["q0"], Question::Noul { .. }));
    assert!(matches!(questions["q1"], Question::Noul { .. }));
    assert!(matches!(questions["q2"], Question::Choice { .. }));
    assert!(matches!(questions["q3"], Question::Score { .. }));
}

#[test]
fn cli_parses_all_subcommands_and_flags() {
    let ask = Cli::try_parse_from([
        "decide",
        "--compact",
        "ask",
        "--input",
        "hello",
        "--noul",
        "ok=Is ok?",
        "--choice",
        "cat=rust,web:Domain?",
        "--score",
        "lvl=low,high:Impact?",
        "--provider",
        "openrouter",
        "--model",
        "perplexity/pplx-decider-v1.3:free",
    ])
    .expect("parse ask");
    assert!(ask.compact);
    assert!(matches!(ask.command, Commands::Ask { .. }));

    let rr = Cli::try_parse_from([
        "decide",
        "rerank-engram",
        "--root",
        "/tmp/repo",
        "--task",
        "Fix bug",
        "--max-tokens",
        "4096",
        "--top-k",
        "5",
        "--min-score",
        "1.5",
        "--packet-only",
    ])
    .expect("parse rerank");
    assert!(matches!(rr.command, Commands::RerankEngram { .. }));

    let ui = Cli::try_parse_from([
        "decide",
        "check-ui",
        "--image",
        "/tmp/shot.png",
        "--check",
        "header=Has header?",
    ])
    .expect("parse check-ui");
    assert!(matches!(ui.command, Commands::CheckUi { .. }));

    let offline = Cli::try_parse_from([
        "decide",
        "--offline",
        "rerank-engram",
        "--boot-json",
        "-",
        "--task",
        "Fix bug",
    ])
    .expect("parse offline");
    assert!(offline.offline);
}

#[test]
fn detects_no_egress_sentinel_from_root_and_repo_flags() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    std::fs::create_dir_all(tmp.path().join(".git")).expect("git");
    std::fs::create_dir_all(tmp.path().join(".engram")).expect("engram dir");
    std::fs::write(tmp.path().join(".engram/no-egress"), "").expect("sentinel");
    let nested = tmp.path().join("crates/core");
    std::fs::create_dir_all(&nested).expect("nested");

    let rr = Cli::try_parse_from([
        "decide",
        "rerank-engram",
        "--root",
        nested.to_str().expect("utf8"),
        "--task",
        "Check",
    ])
    .expect("parse rr");
    let found = detect_command_no_egress_sentinel(&rr.command).expect("sentinel via --root");
    assert!(found.ends_with(".engram/no-egress"));

    let rev = Cli::try_parse_from([
        "decide",
        "review-risk",
        "--repo",
        nested.to_str().expect("utf8"),
    ])
    .expect("parse rev");
    let found_rev = detect_command_no_egress_sentinel(&rev.command).expect("sentinel via --repo");
    assert!(found_rev.ends_with(".engram/no-egress"));

    let bp = Cli::try_parse_from([
        "decide",
        "batch-preflight",
        "--boot-json",
        nested.join("boot.json").to_str().expect("utf8"),
        "--brief",
        "Check",
        "--path",
        nested.join("lib.rs").to_str().expect("utf8"),
        "--min-hot",
        "3",
        "--min-score",
        "1.2",
        "--timeout-ms",
        "600",
        "--compact",
        "--offline",
    ])
    .expect("parse batch-preflight");
    assert!(bp.offline && bp.compact);
    let found_bp =
        detect_command_no_egress_sentinel(&bp.command).expect("sentinel via batch-preflight");
    assert!(found_bp.ends_with(".engram/no-egress"));

    let vc = Cli::try_parse_from([
        "decide",
        "visual-check",
        "--image",
        nested.join("ui.png").to_str().expect("utf8"),
        "--check",
        "header=Clipped header?",
        "--threshold",
        "0.6",
        "--timeout-ms",
        "800",
        "--compact",
        "--offline",
    ])
    .expect("parse visual-check");
    assert!(vc.offline && vc.compact);
    let found_vc =
        detect_command_no_egress_sentinel(&vc.command).expect("sentinel via visual-check");
    assert!(found_vc.ends_with(".engram/no-egress"));
}
