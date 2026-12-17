# libcrux KEM spike

## verdict: pass

A libcrux-backed ML-KEM-768 plugs into hpke 0.15.2's public `Kem` seam and
produces byte-identical wire output. Every existing test passes with
`cargo test --features libcrux --all-features`, including `tests/kat.rs`
(`local_envelope_vector`, `independent_hpke_rs_kat_base` / `tests/data/kat-base.txt`,
and the upstream hpke vector). `cargo clippy --features libcrux --all-features
-- -D warnings` and `cargo check --no-default-features --features libcrux` also
pass.

## what was proven

- `KEM_ID` stays `0x0041`; public key 1184, private seed 64, enc 1088 bytes.
- hpke's `derive_keypair` step was replicated with `shake::Shake256` using
  hpke's `LabeledDerive` layout (`ikm || "HPKE-v1" || "KEM" || 0x0041 ||
  len("DeriveKeyPair") || "DeriveKeyPair" || 64 || ""`). the hpke key schedule
  is untouched.
- libcrux `generate_key_pair(seed)` agrees with hpke/ml-kem `from_seed(seed)`:
  `KeyPair::from_seed` reproduces the committed pk in both KAT files.
- libcrux `encapsulate(pk, m)` consumes exactly 32 rng bytes, like hpke's
  `encapsulate_with_rng`, so fixed-rng envelopes stay byte-identical.
- libcrux `decapsulate` yields the same shared secret as ml-kem's.

## files touched

- `Cargo.toml`: optional `libcrux` feature; optional `libcrux-ml-kem` 0.0.13,
  `shake` 0.1.0 and `subtle` 2.6 deps (lockfile versions unchanged).
- `Cargo.lock`: three deps added to the `wcp-core` entry only.
- `src/libcrux.rs` (new): glue implementing `hpke::Kem` for libcrux ML-KEM-768.
- `src/lib.rs`: `Kem` alias gated on `libcrux`; optional module declaration.
- `SPIKE.md` (new): this note.

## remaining risks

- the glue duplicates hpke's `LabeledDerive` layout and the `b"HPKE-v1"` /
  `b"KEM" || 0x0041` constants. an hpke or libcrux version bump can silently
  break byte-compatibility; re-run the KATs on every bump.
- `derive_seed` uses `as u16` casts on fixed small lengths (13 and 64); safe
  today but a future label change needs a checked conversion.
- libcrux uses its own SHA3/SHAKE path; this spike does not audit it or claim
  constant-time behavior beyond what the dependency provides.
- only the KEM was swapped; AEAD/KDF and the rest of the hpke stack are still
  hpke's. the `hpke::kem::MlKem768` type remains compiled in (used only for its
  size types), so this is not yet a dependency reduction.
- no security-policy, spec or changelog changes were made: this is a
  reversible experiment on its own branch, not a release candidate.
