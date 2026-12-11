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

a crash artifact is never just committed as an artifact. the commit that fixes
the bug turns it into a named regression unit test (or a minimal, valid
`seed-*` when it is a structural input) and records the finding in the
changelog. `artifacts/` stays untracked.
