## Summary

- What changed and why:

## Security & Egress Impact

- [ ] No secrets, personal paths, or hardcoded host paths added
- [ ] Zero-egress invariants preserved (`--offline`, `DECIDE_OFFLINE=1`, `.engram/no-egress`)
- [ ] Fail-closed `v == 1 && ok == true` envelope contract preserved

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo nextest run`
- [ ] `cargo deny check`
