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
    `git tag -s vX.Y.Z -m vX.Y.Z`
    then check `git cat-file -t vX.Y.Z` prints `tag` (a lightweight tag
    prints `commit`), then `git push origin vX.Y.Z`.
    a signed tag is a manual step; the workflow checks that the tag is
    annotated but cannot verify the signature, because the runner has no
    public key of the signer. it also checks that the tag equals
    `v<cargo version>`, that the commit is on `main`, and that the `ci`
    workflow passed for it. the tag must point at the release commit (the
    one that bumped the version and updated the changelog), not a later
    commit; the workflow enforces this by requiring the tagged commit to
    change the version from its parent.
16. create the spec snapshot tag at the same commit as the release tag:
    `git tag -a spec/vX.Y.Z -m spec/vX.Y.Z vX.Y.Z`, then
    `git push origin spec/vX.Y.Z`. after the release, link readme/spec
    references to that immutable snapshot instead of `blob/main`.
    existing historical releases do not yet have spec snapshot tags
    unless created retroactively.
17. verify the crate on crates.io and the build on docs.rs.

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

`release.yml` runs on `v*` tags: it checks tag/version equality, that the
commit is on `main`, and that the `ci` workflow succeeded for it, runs
`cargo test --workspace --all-features` and `cargo package`, exchanges the
oidc token, then runs `cargo publish`. the ci gate covers `cargo deny`,
`cargo audit`, `cargo vet` and the pqc scan. fuzz runs in its own workflow
on pull requests and on a schedule, so it is not part of the tag gate. a
manual `cargo publish` remains a fallback if the workflow cannot run.

## artifact verification

releases are cut from a signed annotated tag and published through crates.io
trusted publishing.

verified today:

- the tag is annotated, equals `v<cargo version>`, points at the release
  commit on `main`, and the `ci` workflow passed for it.
- the crate is published by the trusted-publishing exchange, so crates.io
  records the sigstore provenance and a checksum for the uploaded artifact.

not verified yet:

- no transparency-log proof of the tag or the build.
- no github release attestation for the crate artifact.
- the tag signature itself is not checked by the workflow, because the runner
  has no public key of the signer.

how a user verifies the crate:

- `git verify-tag vX.Y.Z` against the maintainer's public key, then check the
  tag matches the crate version.
- compare the crates.io checksum (the `checksum` in `Cargo.lock` or the index
  entry) with the downloaded `.crate`, and check the sigstore provenance shown
  on crates.io.
- run `cargo vet` in a project that depends on it, or review the
  `supply-chain/` audits and exemptions.

## yank policy

yank only a broken or security-relevant release. publish a fixed patch first,
then yank the bad one. never delete a published version.

## msrv policy

an msrv bump is a minor release and is documented in `CHANGELOG.md`.
