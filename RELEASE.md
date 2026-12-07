# release

## versioning

- `0.x`: patch per job, minor for a new feature group (a mode, a suite, a
  feature flag). breaking changes may land in a minor release.
- batch breaking changes: collect them and ship one minor release with a
  migration note. do not publish more than one minor per day, and never
  several minors in a row just to number individual commits.
- 1.0 is blocked until the conditions in `ROADMAP.md` are met.
- `1.0+`: semver for the public api.

## checklist

1. work from a clean tree on `main`; no uncommitted changes.
2. `cargo fmt --check`.
3. `cargo clippy --all-features --all-targets -- -D warnings`.
4. `cargo test --all-features`, `cargo test --workspace --all-features`
   (includes the interop member) and `cargo test --features hybrid`.
   if property tests were added or changed, run them at least 10 times:
   `for i in $(seq 1 10); do cargo test --all-features --test prop --test prop_hybrid || break; done`
5. `cargo check --no-default-features`.
6. `cargo check --no-default-features --features wasm --target wasm32-unknown-unknown`.
7. `cargo deny check`.
8. `cargo audit`.
9. `python3 tools/pqc_scan.py . --fail-on high` returns zero findings.
10. update `CHANGELOG.md` and `ROADMAP.md`.
11. bump `version` in `Cargo.toml`.
12. `cargo publish --dry-run`.
13. commit and push to the project remote.
14. `cargo publish`.
15. tag the release (`vX.Y.Z`) and push the tag.
16. verify the crate on crates.io and the build on docs.rs.

## yank policy

yank only a broken or security-relevant release. publish a fixed patch first,
then yank the bad one. never delete a published version.

## msrv policy

an msrv bump is a minor release and is documented in `CHANGELOG.md`.
