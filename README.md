# engram-reflex (`decide`)

Fast, zero-unsafe System-1 calibrated decision library and CLI (`decide`) for the Engram-Lens-Reflex (ELR) workflow.

`decide` evaluates batched `noul` (binary), `choice`, and `score` questions against OpenRouter, Gemini Direct, or any OpenAI-compatible Decisions API gateway. Its primary workflow (`rerank-engram`) prunes noisy Engram boot packets in a single batched call while keeping all safety-critical memories intact.

## Quick Install

Requires Rust `1.99+` (or a prebuilt `decide` binary on your `PATH`):

```sh
cargo build --release
install -Dm755 target/release/decide "${HOME}/.local/bin/decide"
```

Verify installation:

```sh
decide --help
```

## Subcommands

- `decide rerank-engram --boot-json <path|-> --task "<task>"` (or `--root <repo>`) — score non-protected hot memories in one batched call and emit a filtered Engram boot packet.
- `decide ask --input <text|@file|-> --noul id=question [--choice id=a,b:q] [--score id=l1,l2:q]` — evaluate arbitrary calibrated questions.
- `decide triage-memory --input <text|@file|->` — classify `worth_remembering`, Engram `kind`, and `secret_risk`.
- `decide review-risk --input <diff|@file|->` (or `--repo <path> --base HEAD`) — score diff risk level, security/data-safety touch, and review tier.
- `decide check-ui --image <path>` — run multimodal UI defect checks against a screenshot.

Global flags:

- `--config <path>` — explicit config JSON path (overrides `DECIDE_CONFIG` and `~/.config/decide/config.json`).
- `--compact` — emit single-line compact JSON.
- `--offline` — disable all outbound HTTP requests (zero-egress mode).

## Corporate / Work Zero-Egress Mode

When working in proprietary or restricted repositories, `decide` supports strict zero-egress controls that block **all** outbound HTTP requests even if an API key is present in your environment:

1. **Per-repo `.engram/no-egress` sentinel (recommended for work repos):**
   Create an empty `.engram/no-egress` file at the repository root:
   ```sh
   mkdir -p .engram && touch .engram/no-egress
   ```
   Whenever `--root <dir>`, `--repo <dir>`, or the current working directory (walking up to the enclosing `.git` root) contains `.engram/no-egress`, `decide` automatically forces offline mode with zero outbound HTTP calls.

2. **Environment variables:**
   ```sh
   export DECIDE_OFFLINE=1
   # or the hook-compatible alias:
   export ENGRAM_RERANK_OFFLINE=1
   ```
   Truthy values: `1`, `true`, `yes`, `on` (case-insensitive).

3. **CLI flag or `config.json`:**
   ```sh
   decide --offline rerank-engram --boot-json - --task "Fix bug"
   ```
   Or set `"offline": true` in `~/.config/decide/config.json`.

**Offline behavior:**
- `rerank-engram` validates the input Engram envelope fail-closed (`v == 1 && ok == true`), makes **zero** network requests, and returns the original validated packet unchanged with `stats.fallback_used: true`, `stats.offline: true`, and `stats.error` stating why offline mode activated.
- Direct LLM commands (`ask`, `triage-memory`, `review-risk`, `check-ui`) make **zero** network requests and return `ok: false`, `offline: true`, with a clear `error` message.

## Custom Enterprise / Local Gateway (`DECIDE_BASE_URL`)

Route OpenRouter/OpenAI-compatible Decisions requests to an internal corporate gateway or local endpoint instead of `openrouter.ai`:

- **Environment variable (highest precedence):**
  ```sh
  export DECIDE_BASE_URL="https://llm-gateway.internal.example/v1/decisions"
  ```
- **Config file (`~/.config/decide/config.json`):**
  ```json
  {
    "base_url": "https://llm-gateway.internal.example/v1/decisions",
    "default_text_model": "internal/decider-v1",
    "timeout_ms": 4000,
    "offline": false
  }
  ```

`base_url` must use `http://` or `https://` with a non-empty host.

## Configuration & Secrets

- Config resolution order: `--config <path>` -> `DECIDE_CONFIG` -> `~/.config/decide/config.json` -> built-in defaults.
- API keys are resolved from `OPENROUTER_API_KEY` / `GEMINI_API_KEY` in the environment first, then `secrets_file` (default `~/.config/secrets/ai-keys.env`).
- Home-directory `~` expansion uses `HOME` on Unix and falls back to `USERPROFILE` on Windows.
- `anthropic.env` and `ANTHROPIC_API_KEY` are explicitly refused. Loaded secrets are redacted from error output.

## Fail-Closed Contract & Safety Shield

`rerank-engram` enforces strict envelope and memory-retention invariants:

- **Fail-closed v1 envelope:** Input packets must be JSON objects with integer `v == 1`, boolean `ok == true`, `data` object, and `data.hot` array of objects. Invalid envelopes fail closed even in `--offline` or `--dry-run` mode: `decide rerank-engram` exits non-zero with **zero stdout** and writes structured error JSON to `stderr`.
- **Mandatory retention immunity:** Memories with `pinned: true`, `kind: "invariant"`, or normalized tags `security`, `data-safety`, or `invariant` (in either a structured `tags` array or a `[tags: ...]` footer line) are never sent for pruning and are always retained.

## Hook Wiring

Pipe `engram --read-only boot` into `decide rerank-engram` from any SessionStart hook using only `PATH`:

```sh
engram --root "$PWD" --read-only boot --max-tokens 8192 \
  | decide rerank-engram --boot-json - --task "Current session task" --top-k 10 --timeout-ms 3500 --compact
```

In hook consumers, treat a reranked packet as active only when `ok == true`, `stats.fallback_used != true`, `stats.error` is absent, and `packet.v == 1 && packet.ok == true`; otherwise fall back cleanly to the unpruned `engram boot` output.

## Development Quality Gate

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo nextest run
cargo deny check
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
