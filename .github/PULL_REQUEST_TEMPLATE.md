# summary

<!-- what changed and why -->

## checklist

- [ ] what changed is described above
- [ ] tests added or updated for the change
- [ ] SPEC.md and CHANGELOG.md updated for wire-format or API changes
- [ ] no new classical crypto in the default path (no rsa, ecc, x25519, ed25519, p-curves)
- [ ] `cargo fmt` passes
- [ ] `cargo clippy --all-features -- -D warnings` passes
- [ ] `cargo test --all-features` passes
- [ ] `cargo test --features hybrid` passes
- [ ] dependency bumps reran the KAT vectors
- [ ] linked issue: #
