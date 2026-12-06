//! File/stdin input readers and bounded-timeout subprocess runners for the `decide` CLI.

use std::fs;
use std::io::{self, Read as _};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use engram_reflex::secret::expand_tilde;

const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(15);
const SUBPROCESS_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_SUBPROCESS_ERR_CHARS: usize = 300;

/// Resolve inline text, `@path` file contents, or `-` stdin.
pub fn read_text_arg(value: Option<&str>) -> Result<String, String> {
    let Some(raw) = value else {
        return Ok(String::new());
    };
    if raw == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|err| format!("failed to read stdin: {err}"))?;
        return Ok(buf);
    }
    if let Some(file_spec) = raw.strip_prefix('@')
        && !file_spec.is_empty()
    {
        let path = expand_tilde(file_spec);
        if !path.is_file() {
            return Err(format!("input file not found: {}", path.display()));
        }
        return fs::read_to_string(&path)
            .map_err(|err| format!("failed to read input file {}: {err}", path.display()));
    }
    Ok(raw.to_owned())
}

/// Load an Engram boot packet from `--boot-json` (path or `-`) or `engram --read-only boot`.
pub fn load_boot_packet(
    root: Option<&str>,
    boot_json: Option<&str>,
    max_tokens: usize,
) -> Result<Value, String> {
    let raw = if let Some(boot_spec) = boot_json {
        if boot_spec == "-" {
            read_text_arg(Some("-"))?
        } else {
            let path = expand_tilde(boot_spec);
            fs::read_to_string(&path)
                .map_err(|err| format!("failed to read boot JSON {}: {err}", path.display()))?
        }
    } else if let Some(root_spec) = root {
        let root_path = expand_tilde(root_spec);
        let root_str = root_path.to_string_lossy().into_owned();
        let max_tok_str = max_tokens.to_string();
        run_subprocess(
            "engram",
            &[
                "--root",
                &root_str,
                "--read-only",
                "boot",
                "--max-tokens",
                &max_tok_str,
            ],
            "engram boot",
        )?
    } else {
        return Err("rerank-engram requires --root or --boot-json".to_owned());
    };

    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|err| format!("failed to parse engram boot JSON: {err}"))?;
    if !parsed.is_object() {
        return Err("engram boot JSON must be an object".to_owned());
    }
    Ok(parsed)
}

/// Load diff text from `--input` or `git -C <repo> diff <base>`.
pub fn load_diff_input(
    input: Option<&str>,
    repo: Option<&str>,
    base: &str,
) -> Result<String, String> {
    if let Some(raw_input) = input {
        return read_text_arg(Some(raw_input));
    }
    let Some(repo_spec) = repo else {
        return Err("review-risk requires --input or --repo".to_owned());
    };
    let repo_path = expand_tilde(repo_spec);
    let repo_str = repo_path.to_string_lossy().into_owned();
    let diff = run_subprocess("git", &["-C", &repo_str, "diff", base], "git diff")?;
    if diff.trim().is_empty() {
        return Err(format!(
            "no diff found in {} against {base}",
            repo_path.display()
        ));
    }
    Ok(diff)
}

/// Format a JSON value as either compact or pretty-printed output.
pub fn format_json(value: &Value, compact: bool) -> String {
    if compact {
        serde_json::to_string(value).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    } else {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    }
}

fn run_subprocess(program: &str, args: &[&str], label: &str) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                format!("{label} binary not found: {program}")
            } else {
                format!("{label} failed to spawn: {err}")
            }
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = thread::spawn(move || read_pipe(stdout_pipe));
    let stderr_handle = thread::spawn(move || read_pipe(stderr_pipe));

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= SUBPROCESS_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{label} timed out after {}s",
                        SUBPROCESS_TIMEOUT.as_secs()
                    ));
                }
                thread::sleep(SUBPROCESS_POLL_INTERVAL);
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{label} wait error: {err}"));
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    if !status.success() {
        let raw_detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        let snippet: String = raw_detail.chars().take(MAX_SUBPROCESS_ERR_CHARS).collect();
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_owned());
        return Err(format!("{label} failed (exit {code}): {snippet}"));
    }
    Ok(stdout)
}

fn read_pipe<R: io::Read>(pipe: Option<R>) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = reader.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}
