# libcrux backend decision

## context

`ROADMAP.md` lists an optional libcrux backend behind a feature flag. The
spike on branch `spike/libcrux-kem` (`ccfa2a8`) proved that a libcrux-backed
ML-KEM-768 can plug into hpke 0.15.2's public `Kem` seam and passes every
existing test byte-identically, including `tests/kat.rs` and
`tests/data/kat-base.txt`.

## decision

Do not merge the spike into `main` in this cycle. v1 wire format and the
crate rule that only hpke 0.15.2 composes the envelope crypto stay intact.

## rationale

- The spike is KEM-only. SHAKE128 and AES-GCM remain hpke/RustCrypto.
- It replicates hpke's KEM `LabeledDerive` layout in wcp code. That is a
  spec-derived KEM detail, not the HPKE key schedule, but it is still code
  maintained here and must be rechecked on every hpke or libcrux bump.
- Libcrux SHA3/SHAKE and its constant-time behaviour are not independently
  audited by this project.
- The spike does not yet reduce dependencies: hpke's `MlKem768` size types
  remain compiled in.
- The full hpke-rs/libcrux route is not a feature-flag change: it needs the
  `Vec`-only API and would conflict with the no-alloc inout surface, the
  per-call caller RNG contract and the MPL-2.0 licence.

## consequences

- Keep `spike/libcrux-kem` as evidence. Revisit at a v2 decision point or
  after independent review.
- Any future merge must pass all KATs byte-identically, amend `AGENTS.md`,
  update `SPEC.md` and add a changelog entry in the same change.
- A version bump of hpke or libcrux-ml-kem without re-running the KATs is not
  acceptable for this backend.

## alternatives rejected

- Replacing hpke with hpke-rs: rejected for this cycle (see rationale).
- Hand-rolling the HPKE key schedule over libcrux primitives: rejected; it
  conflicts with the no-custom-crypto rule.
