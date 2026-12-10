# fuzzing

`cargo fuzz` targets live in `fuzz_targets/`. the committed `corpus/<target>/seed-*`
files are derived from the vectors in `tests/data/` so each target starts from
valid structures. generated corpus entries and `artifacts/` are ignored by git.

## artifact policy

a crash artifact is never just committed as an artifact. the commit that fixes
the bug turns it into a named regression unit test (or a minimal, valid
`seed-*` when it is a structural input) and records the finding in the
changelog. `artifacts/` stays untracked.
