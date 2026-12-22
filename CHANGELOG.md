# changelog

## 0.16.1

- bump the crypto dependencies (`hpke 0.15.3`, `hpke-rs 0.8.3`) and refresh
  their `cargo vet` exemptions; no wire-format change.
- bump the ci install action.
- run mutation testing with the hybrid feature so suite-2 branches are
  exercised; gate the score at 92%.
- document why the remaining prefix-length and seal-error mutants are
  equivalent.

## 0.16.0

- add an embedded fixed-buffer example.
- record the libcrux backend decision in `ADR-libcrux.md`.
- close the top surviving header, info and export mutants.
- add SHA-256 provenance hashes for the vector suite.
- replay every committed fuzz seed as a regression test outside libFuzzer.
- gate the weekly mutation job at 90% by parsing its outcomes report.
- add a versioned vector suite manifest and compile-time crypto size checks.
- document dependency-bump gates and enforce artifact triage in fuzz CI.
- add exhaustive parser-order tests and a full metadata boundary sweep.
- raise the coverage gate to 91% and document the v1 signature freeze.
- benchmark `export_authenticated`, the capped/exact/owned opens and text
  keys.
- add `SuiteKind` and `Envelope::suite_kind`/`Metadata::suite_kind`.
- add `OwnedPsk` and `PrivateKey::seed_zeroizing`.
- import mozilla, google and bytecode-alliance audits into cargo vet
  (35 crates audited, exemptions down to 169).
- gate coverage at 90% and document spec snapshot tags.

## 0.15.1

- fix a secret left in the caller buffer when text decoding fails, and
  zeroize the text decode output on every error path.
- unify `Psk::new` length errors and document the export buffer contract.
- make `is_authentication` conservative for `bad_signature` and map hpke
  errors exhaustively.
- single-source the x-wing suite id.
- remove os-rng dependence from proptests and fix the hybrid-inout cfg.
- drift-check the psk vector and add negative corpus cases (wrong key, wrong
  aad, appended byte, bad armor, empty plaintext).
- strengthen the fuzz targets and cache only the target corpus.

## 0.15.0

migration notes: text key decoding now requires the canonical case
(lowercase public, uppercase secret); `Error` gained `TooLarge` and
`BadArmor` (the enum is `#[non_exhaustive]`); `hybrid` still enables `alloc`,
and the new `hybrid-inout` enables the x-wing suite without it.

- check that doc links resolve and that every `--features` name in the docs
  exists.
- add `to_text_secret` and the multi-key `text::parse_many`/`parse_many_at`.
- extend the negative corpus to the psk and hybrid surfaces, with armor and
  file-key fields.
- add a fuzz dictionary and a corpus minimization step.
- add a coverage workflow (report only, no threshold yet).
- let the passphrase example read env/fd sources with caps and work-factor
  bounds; add `--json` to the inspect example.
- add the metadata size fields, `Metadata::suite_name` and
  `open_exact`/`open_psk_exact`.
- add `text::abbreviate` and cap the text key length.
- bound the armor line scan and add independent armor tests.
- document non-malleability, unlinkability, key management and
  troubleshooting.
- pin the toolchain and stop persisting checkout credentials.
- add the `text` feature: bech32 key encoding (`wcp1...`,
  `WCP-SECRET-KEY-1...`) with buffer variants.
- add the `armor` feature: pem-like envelope armor with no-alloc buffer
  variants.
- add `open_owned` and the psk/hybrid variants, returning
  `Zeroizing<Vec<u8>>`; re-export `Zeroizing`.
- enable `zeroize/alloc` explicitly from the `alloc` feature.
- add `open_capped`/`open_psk_capped` and `Metadata::fits`, so untrusted
  envelopes can be size-capped before allocating; a cap overflow is
  `Error::TooLarge`.
- zeroize the text encode/decode intermediates and require the canonical key
  case.
- add `armor::armor_len`/`max_decoded_len`, zero partial armor output on error
  and batch the armor writer.
- deny broken intra-doc links; add the mutants and criterion workflows.
- add `Envelope::is_hybrid` and a distinct `Error::BadArmor`.
- document that a low-order x25519 public key half parses and seals but
  never opens; sweep the parse benchmark over envelope sizes.
- add an inspect example and a text fuzz target; fail ci on a dirty tree and
  run the alloc-only tests.
- implement `ZeroizeOnDrop` for the private key types and assert a payload
  digest in the negative corpus.
- version the negative corpus format and make the vector parsers ignore
  unknown keys.
- refine the passphrase and terminal host contract and the passphrase example.
- the corpus driver reports every failing case at once.
- add a negative vector corpus driving every api surface.
- run the whole test matrix daily and add a dependency canary on push.
- fix `dearmor_into` rejecting a final line ending in `\r` without a newline.
- add edge-case tests for armor, text, parse boundaries and inout buffers.
- add generative parse properties and tighten the fuzz invariants.
- document the inout buffer contracts and add a passphrase example.
- add a label registry to the spec.
- add `export_authenticated` and `export_psk_authenticated` (base and
  hybrid), which verify the envelope before exporting.
- restructure the spec: conventions and grammar, document status, version
  and error registries, a complete vector table, security considerations and
  references.
- document key custody, the secret inventory and the text case rule.
- harden the safe file io example and run it on every os.
- document host duties per platform, the extension scope and strict parsing.
- add a psk vector and seed the fuzz corpora from the committed vectors.

## 0.14.0

- add `Metadata` and `Envelope::metadata()`.
- add `seal_inout_slice` and `open_inout_slice` with borrow-tied output.
- cross-check the hybrid suite against hpke-rs in both directions.
- use checked length arithmetic when sealing and zero the buffer if the aead
  fails.
- return `bad key` instead of panicking when a serialized key size differs.
- test that the suite's enc length matches the kem's.
- test that a repeated rng state repeats envelopes, and that advancing differs.
- test that `export` succeeds on a tampered envelope and that `Psk` debug
  redacts its key.
- docs: allocation limits, a crypto misuse checklist and a crypto review
  checklist.
- document host responsibilities and the trust boundary.
- property tests: parse roundtrip and open never panics.
- interop: mutated envelopes are rejected by both implementations.
- add a safe file output example.
- `Error`: add `is_authentication()` and a stable `code()`.
- add negative envelope tests: parse rejections, tamper matrix, key lengths,
  cross-suite opens.
- document the feature matrix and set `required-features` on test targets.
- add boundary-length tests for the inout and alloc apis.
- fuzz: assert the canonical parse roundtrip and that a failed open leaves no
  plaintext in the output.
- test that the committed text vectors match their documented schema.
- share the deterministic test rng between the integration tests.
- document the 1.x envelope compatibility promise.
- check the suite registry against the spec table in a unit test.
- extract a shared test fixture for the base and hybrid suites.
- check that the committed text vectors match their generator.
- add `hybrid-inout` so the x-wing suite works without `alloc`.
- add independent hpke-rs/libcrux kat vectors for both suites.
- centralize suite ids and encapsulated key lengths in one type (internal,
  api unchanged).
- ci: run the test suite on linux, macos and windows.
- ci: add a weekly dependency canary.
- seed the fuzz corpora from the committed vectors.
- exercise the committed vectors through every public api.
- readme: ciphertext length reveals plaintext length.
- spec: document the observer-visible fields, the limits table and the suite
  lifecycle; consolidate the threat model in security.md.
- release: require the tag to point at the version-bump commit.
- tests: share the vector field helper and assert the kem shared secret and
  every export value.
- benches: add a payload-size sweep with throughput.
- `open` (alloc, base and psk) decrypts through the shared inout path and
  zeroes the buffer on failure.
- compile-time check that the base and hybrid suite ids differ.
- spec: normative parse order, the suite registry, and randomness rules.
- add a low-order x25519 negative test for the hybrid suite.
- parse: check version and suite before the full length, matching the spec's
  error precedence.

## 0.13.0

- release workflow: retry the ci lookup, fail closed on registry errors,
  and require an annotated tag.
- signed example: use the fips 204 context string for the label.
- `open_inout`: zero the output buffer when opening fails.
- breaking: `Psk::new` rejects an empty key; use the base api for base mode.
- breaking: `hybrid::Kem` is no longer public.
- `sig`: malformed signatures return `bad signature`.
- docs: export does not validate mode or psk, no forward secrecy, symmetric
  security level, and stale spec statements fixed.
- key parsing returns `bad key` instead of panicking on an upstream size
  mismatch.
- breaking: `sig::sign` returns `Result`.
- breaking: `Psk` is only exported with `alloc`.

## 0.12.0

- ci: run the fuzz targets on pull requests and weekly.
- ci: add `cargo vet` and a cached `cargo-public-api` install; dependencies
  are not audited, exemptions are not audits.
- add `release.yml` with crates.io trusted publishing on `v*` tags.
- document signed tags, trusted publisher setup and the release rhythm.
- record the official vector source (`draft-ietf-hpke-pq-05`); no official
  vector covers the shake128 suites.
- track the `hpke-pq` and `x-wing` drafts in the spec and roadmap.
- add a canary test that a failed open leaves no plaintext in the buffer.
- readme: when to use and when not to use.
- add a signed-envelope example and the recommended signature pattern.
- add rustdoc examples to every public type and free function.
- signature pattern: add a fixed, length-prefixed label and document
  cross-protocol key reuse.
- make the independent-vector gap visible for suites `0x01` and `0x02`.
- release workflow: require the tag to be on `main` and its `ci` run to pass.
- `sig`: add `sign_with_context` and `verify_with_context` (fips 204 context,
  at most 255 bytes).
- spec: define how long old envelope versions stay readable.

## 0.11.4

- fix property tests that assumed a single suite when hybrid is enabled.

## 0.11.3

- fix the `context` and `inout` examples, which used ikm shorter than 32
  bytes and panicked since 0.10.0.
- ci: run every example on stable, so examples cannot break silently.
- add property tests for the hybrid suite (parse, roundtrip, tamper) and for
  psk mode (roundtrip, wrong key).
- link the readme docs section and the remaining file references.
- pin github actions to commit shas and give install-action explicit tools.
- cite the upstream zeroize behavior for ml-kem and x-wing in the spec.
- document `cargo test --workspace` for the interop member.

## 0.11.2

- add psk and hybrid examples.
- add property tests for envelope parsing, seal/open and tamper rejection.
- ci: check the `thumbv7em-none-eabihf` and `i686` targets.

## 0.11.1

- move the hpke-rs interop test to a separate workspace member so the root
  package tests run on msrv 1.89.
- ci: run `cargo test` on msrv 1.89 and `cargo test --workspace` on stable.
- benchmark `private_from_seed` and document that `open`/`export` expand the
  seed on every call (about 70 µs); the expanded key is not kept resident.
- ci: cache the cargo-public-api install and use a single nightly toolchain.
- move the psk and inout paths to shared generic helpers in `env.rs`
  (internal refactor, no public api change; verified with
  `cargo +nightly public-api -ss --all-features | diff -u api.txt -`).
- document `from_ikm` guidance per suite: 64 bytes for suite 1, 32 bytes
  for suite 2, following each private seed length.

## 0.11.0

- add hybrid psk mode: `hybrid::{seal_psk, seal_psk_with_rng, open_psk, export_psk}`.
- add hybrid no-alloc path: `hybrid::{seal_inout_with_rng, open_inout}`.
- expand fuzz targets: keys, psk, sig and a suite-aware envelope target.
- document measured performance in the readme and fix the bench ikm length.
- regenerate the public api baseline with all features.

## 0.10.0

- breaking: `KeyPair::from_ikm` (base and hybrid) returns `Result` and
  rejects ikm shorter than 32 bytes with `bad length`.
- breaking: the internal hpke suite aliases (`Kem`, `Kdf`, `Aead`) are no
  longer public; depend on `hpke` directly if you need them.
- lower msrv to 1.89 after verifying `cargo check --all-features` and the
  test suite on 1.89.0 (interop test excluded, its dev-dependency needs a
  newer toolchain).
- add a public api baseline (`api.txt`) checked in ci.

## 0.9.0

security hardening from an internal review:

- reject `info`, psk key or psk id longer than `u16::max` before hpke can
  panic on them (`bad length`).
- `info_into` and `info` use checked length arithmetic.
- `Psk::new` rejects non-empty keys shorter than 32 bytes.
- zeroize the temporary ml-dsa seed in `sig::KeyPair::from_seed`.
- document that `open_inout` leaves `out` unspecified on error.
- add `export_psk` and state that `export` is base-mode only.
- fuzz the open path with variable info and hybrid inputs.

## 0.8.0

breaking naming cleanup ahead of 1.0:

- `write_info` is now `info_into`.
- `seal_inout` is now `seal_inout_with_rng`.
- `PrivateKey::as_bytes` is now `as_seed`; `PRIVATE_LEN` is now `PRIVATE_SEED_LEN`
  (base and hybrid).
- `sig::SigKeyPair` is now `sig::KeyPair`; `public_bytes` is now `verifying_key`;
  `from_seed` takes `&[u8]` and returns `Result`.
- `missing_docs` is denied, not warned.
- add docs.rs feature annotations and a `Send + Sync` auto-trait test.

## 0.7.0

breaking api cleanup ahead of 1.0:

- `Envelope` fields are private; use `version()`, `suite()`, `enc()`, `ct()`.
- `Psk` fields are private; use `Psk::new(key, id)`, `key()`, `id()`. its
  `Debug` output redacts the key.
- `export` no longer takes an unused `aad` argument.
- `Error` is `#[non_exhaustive]` and implements `core::error::Error` without
  `std`.
- re-export `rand_core` so callers do not need a direct `hpke` dependency.
- add `KeyPair::generate_with_rng` (base and hybrid); document the panic in
  `generate`.
- enable `ml-dsa` zeroize for the `sig` feature.
- gate tests and the crate doctest so `cargo test --no-default-features`
  passes, and add a no-alloc test.
- gate `extern crate alloc`.

## 0.6.2

- add criterion benchmarks for the default and hybrid suites.
- add `CONTRIBUTING.md` and `RELEASE.md` (versioning, checklist, yank, msrv).
- add github issue forms, a pull request template and dependabot config.
- document the msrv policy in `SECURITY.md`.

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
- document header binding and the post-quantum advisory reading in spec.md.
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
