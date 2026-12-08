# release

## versioning

- `0.x`: patch per job, minor for a new feature group (a mode, a suite, a
  feature flag). breaking changes may land in a minor release.
- batch breaking changes: collect them and ship one minor release with a
  migration note. do not publish more than one minor per day, and never
  several minors in a row just to number individual commits.
- do not cut a release only for tests, docs or ci changes; ship them with
  the next real change.
- 1.0 is blocked until the conditions in `ROADMAP.md` are met.
- `1.0+`: semver for the public api.

## checklist

1. work from a clean tree on `main`; no uncommitted changes.
2. `cargo fmt --check`.
3. `cargo clippy --workspace --all-features --all-targets -- -D warnings`.
4. `cargo test --all-features`, `cargo test --workspace --all-features`
   (includes the interop member) and `cargo test --features hybrid`.
   if property tests were added or changed, run them at least 10 times:
   `for i in $(seq 1 10); do cargo test --all-features --test prop --test prop_hybrid || break; done`
5. `cargo check --no-default-features`.
6. `cargo check --no-default-features --features wasm --target wasm32-unknown-unknown`.
7. `cargo deny check`.
8. `cargo audit`.
9. `cargo vet --locked`.
10. `python3 tools/pqc_scan.py . --fail-on high` returns zero findings.
11. update `CHANGELOG.md` and `ROADMAP.md`.
12. bump `version` in `Cargo.toml`.
13. `cargo publish --dry-run`.
14. commit and push to the project remote.
15. create a signed tag matching the crate version and push it:
    `git tag -s vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`.
    the `release` workflow checks that the tag equals `v<cargo version>`.
16. verify the crate on crates.io and the build on docs.rs.

## trusted publishing

the `release` workflow publishes with a short-lived token from crates.io
trusted publishing, not a stored secret. the owner must set this up once:

1. on crates.io: account settings -> trusted publishing -> add publisher.
2. fill in: repository owner `oqullcan`, repository `wcp-core`, workflow
   file `release.yml`, environment `release`.
3. on github: create the `release` environment (settings -> environments),
   optionally with protection rules.
4. keep the workflow file name and the environment name unchanged,
   otherwise crates.io rejects the token request.

`release.yml` runs on `v*` tags: it checks tag/version equality, runs
`cargo test --workspace --all-features` and `cargo package`, exchanges the
oidc token, then runs `cargo publish`. a manual `cargo publish` remains a
fallback if the workflow cannot run.

## yank policy

yank only a broken or security-relevant release. publish a fixed patch first,
then yank the bad one. never delete a published version.

## msrv policy

an msrv bump is a minor release and is documented in `CHANGELOG.md`.
