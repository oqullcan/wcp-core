# contributing

wcp-core is an embeddable post-quantum sealed-envelope library for rust: pure
byte-slice apis, no runtime, no i/o, no global state.

## scope

keep it small, simple and config-free. the library does no i/o, starts no
runtime and keeps no global state; callers bring the rng, buffers, keys and
custody.

## build and test

```sh
cargo test --all-features
cargo test --workspace --all-features
cargo test --features hybrid
cargo fmt --check
cargo clippy --all-features --all-targets -- -D warnings
cargo check --no-default-features
cargo check --no-default-features --features wasm --target wasm32-unknown-unknown
```

`--all-features` covers `std`, `sig`, `hybrid` and `wasm`. run the dedicated
`hybrid` command as well when touching suite `0x02`. the hpke-rs interop test
is a separate workspace member so it does not raise the msrv; `--workspace`
includes it.

## msrv

the minimum supported rust version is 1.89, edition 2024. do not raise it in a
pull request without a matching changelog entry.

## crypto rules

- no custom crypto. primitives come from hpke 0.15.2 only.
- post-quantum defaults: ml-kem-768, shake128, aes-gcm-128.
- no classical asymmetric defaults or fallbacks. hybrid and signature helpers
  stay behind non-default features.
- aead only. no raw block modes, no md5, sha1, des or rc4.
- no unsafe code, no panic on untrusted input, secrets zeroized on drop.

## dependencies

- stay at the latest compatible versions.
- every hpke or ml-kem bump is reviewed against its changelog, then the full
  suite and kat vectors are rerun.
- crypto dependency updates arrive as a single dependabot pr and must pass
  `cargo test --workspace --all-features` before merging.
- dependabot pins `rust-toolchain` to the `master` commit; the `toolchain:`
  input selects the channel, so the pin is not the channel itself.
- keep `cargo deny check` and `cargo audit` clean.

## dependency bumps

for any crypto dependency bump (hpke, ml-kem, ml-dsa, x-wing, zeroize, sha3,
shake, aes, rand_core, getrandom), work on a branch and run this checklist
before merging:

```sh
cargo update
cargo test --workspace --all-features
cargo test -p interop --all-features
python3 tools/pqc_scan.py . --fail-on high
cargo deny check
cargo audit
cargo vet --locked
```

`cargo update` changes only the local `Cargo.lock`; commit that change with the
bump and review the upstream changelog. `cargo test -p interop --all-features`
runs the hpke-rs interop kat against the known-answer vectors. all committed
vectors (`tests/data/`, `tests/vectors/`) and doctests must pass unchanged; the
workspace test above covers them, and doctests can be rerun with
`cargo test --all-features --doc`. if accepted bytes change, update spec, kat
and changelog in the same commit.

dependabot crypto prs must not be merged with `cargo vet` failures. minimize
existing exemptions with `cargo vet import` before adding any new exemption;
a new exemption is a last resort, not a way around a failed vet.

## security reports

do not open public issues for vulnerabilities. see `SECURITY.md` for the private
reporting process.

## issues

- open an issue for a bug or a small proposal with the crate version, a
  minimal reproducer and the expected result.
- report vulnerabilities privately per `SECURITY.md`, never in a public issue.

## strings

user-facing strings (error messages, printed output) are lowercase english
with no trailing period.

## property tests

`*.proptest-regressions` files are committed: they replay inputs that once
failed. when property tests are added or changed, run them at least 10 times
before tagging:

```sh
for i in $(seq 1 10); do cargo test --all-features --test prop --test prop_hybrid || break; done
```

## commits

- subject: lowercase imperative, optional `scope:` prefix (`env`, `key`,
  `sig`, `hybrid`, `spec`, `ci`, `release`). no type prefixes like `feat` or
  `fix`.
- body explains why, and the compatibility effect.
- the changelog line belongs in the same commit as the change, not a later
  "record changes" commit.
- a wire or parser fix ships with its regression vector in the same commit.

## reviewing crypto changes

- does the regression test fail on the parent commit and pass after?
- does a parse boundary return a typed error instead of skipping?
- are lengths checked before allocation or slice arithmetic?
- if accepted bytes change, are spec, kat and changelog in the same commit?
- is the default pq path unaffected, or was the full kat rerun?
- do errors and `Debug` output avoid key material and secret-dependent
  branches?

## pull requests

- keep changes small and reversible.
- add tests for every behavior change.
- update `SPEC.md`, the kat vectors and `CHANGELOG.md` together when the wire
  format changes.
- run the checks above before opening the request.

## license

licensed under MIT OR Apache-2.0. by contributing you agree that your changes
are dual-licensed under the same terms.
