# fuzzing

`cargo fuzz` targets live in `fuzz_targets/`. the committed `corpus/<target>/seed-*`
files are derived from the vectors in `tests/data/` so each target starts from
valid structures. generated corpus entries and `artifacts/` are ignored by git.

## dictionary

`dictionaries/wcp.dict` holds the structural tokens the parsers look for: the
envelope header bytes, armor markers, bech32 key prefixes and a few short
hex-ish strings. `parse`, `open`, `armor` and `text` pass it with `-dict=`, run
from the repository root:

```sh
cargo +nightly fuzz run parse -- -dict=fuzz/dictionaries/wcp.dict
```

## corpus minimization

before the timed run, ci runs `cargo fuzz cmin` for `parse` and `open` so the
cached corpus stays small and coverage-focused. cmin keeps one input per
coverage edge and drops the rest. `armor` and `text` are skipped to keep the
job fast; run cmin locally for them when their corpus grows large:

```sh
cargo +nightly fuzz cmin armor
```

## artifact policy

a crash artifact is never just committed as an artifact. an artifact left under
`fuzz/artifacts/` without a named regression test is not an acceptable
long-term state. the workflow for every finding:

1. minimize the artifact with `cargo fuzz cmin <target>`.
2. copy it to a named regression test in `tests/` with a comment naming the
   fuzz target and the finding commit (or a minimal, valid `seed-*` when it is
   a structural input).
3. remove it from `fuzz/artifacts/` before the fixing commit lands, and record
   the finding in the changelog.

`artifacts/` stays untracked. ci fails if any file remains under
`fuzz/artifacts/` unless `ALLOW_FUZZ_ARTIFACTS=1` is set for an intentional
investigation commit; the artifact is uploaded first so it stays downloadable.
