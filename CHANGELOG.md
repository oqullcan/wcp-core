# changelog

## 0.6.1

- add repository metadata pointing at the public github repo.
- allow pushing to the user's own remote in AGENTS.md.

## 0.6.0

- add non-default `hybrid` feature: x-wing (x25519 + ml-kem-768) suite `0x02`.
- add suite-aware envelope parsing and `hybrid` key types, seal, open, export.
- keep suite `0x01` pure pq as the default; suites never mix.
- add hybrid tests: roundtrip, suite confusion, tampering, keys, fixed rng.
- pin a suite `0x02` kat vector in `tests/data/hybrid.txt`.
- use `XWingRejectNonContrib` and document that it is X-Wing draft-06, not rfc 10024.
- zeroize serialized private-key temporaries.
- `info` now returns `Result` instead of panicking on an oversized prefix.
- document that `export` does not authenticate and ignores `aad`.
- fuzz targets now build with the `hybrid` feature.

## 0.5.1

- add a vendored crypto inventory scanner under `tools/` and run it in ci.
- scanner reports zero weak-crypto findings on this repo.

## 0.5.0

- add optional `sig` feature with ml-dsa-65 (fips 204) sign and verify.
- add `bad signature` error.
- note that hpke auth mode does not apply to ml-kem.

## 0.4.0

- add psk mode: `Psk`, `seal_psk`, `seal_psk_with_rng`, `open_psk`.
- add `bad psk` error.
- document that the mode is not encoded in the envelope.
- add psk tests: roundtrip, wrong key or id, mode mixing, bad bundle.

## 0.3.5

- expand api tests: invalid enc, oversized inputs, long info prefix, export.
- document that `export` does not authenticate the envelope.

## 0.3.4

- pass `cargo deny check` and `cargo audit` locally.
- document dependency update policy and the one known advisory.

## 0.3.3

- add interop test: hpke-rs with the libcrux backend opens our envelopes.
- allow MPL-2.0 for dev-only dependencies in deny.toml.

## 0.3.2

- add cargo-fuzz targets for envelope parsing and opening.
- smoke-run both targets on nightly.

## 0.3.1

- raise msrv to 1.100 and update ci matrix.
- confirm dependencies at latest compatible versions.
- document age-inspired header binding and nsa advisory reading in spec.md.
- add optional x25519mlkem768 hybrid mode to roadmap.

## 0.3.0

- add roadmap for portability, authentication, and stability phases.
- verify `no_std + alloc` build on `wasm32-unknown-unknown`.
- add `wasm` feature alias and document caller-provided rng.
- add alloc-free `seal_inout`, `open_inout`, `write_info` apis.
- add inout interop and buffer-error tests.
- add msrv and wasm checks to ci.
- add dependency audit config.
- polish readme and docs.rs metadata.

## 0.2.0

- replace the template `add` api with a post-quantum sealed-envelope api.
- default suite: ml-kem-768, shake128, aes-gcm-128.
- add `KeyPair`, `PublicKey`, `PrivateKey`, `seal`, `open`, `export`, `info`.
- add strict envelope parsing and typed errors.
- add `SPEC.md`, `SECURITY.md`, upstream pq kat and a local envelope vector.
- add doc examples for basic use and custom context.
- no binary, no i/o, no global state.
- no github remote; local commits only.
