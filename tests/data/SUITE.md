# vector suite manifest

this file is the inventory for the committed test-vector suite. it records the
suite version, the files that belong to the suite, and where each file came
from. `tests/vector_schema.rs` checks that every file in `tests/data/` is
named here, so a vector cannot ship undocumented.

## suite version

suite_version: 1

the version increments when the file set or the on-disk format changes in a
way an older consumer cannot read: adding a vector, changing a schema, or
regenerating vectors with a different producer all require a bump and a note
below. this version is text-only; no binary payloads.

## file inventory

| file | location | provenance | schema / consumer |
| --- | --- | --- | --- |
| SUITE.md | tests/data/ | local-generated (this manifest) | this file |
| env.txt | tests/data/ | local-generated | tests/vectors/README.md |
| hybrid.txt | tests/data/ | local-generated | tests/vectors/README.md |
| psk.txt | tests/data/ | local-generated | tests/vectors/README.md |
| negative.txt | tests/data/ | local-generated | tests/vectors/README.md |
| kat-base.txt | tests/data/ | independent hpke-rs/libcrux | tests/vectors/README.md |
| kat-hybrid.txt | tests/data/ | independent hpke-rs/libcrux | tests/vectors/README.md |
| pq-mlkem768-hkdfsha256-aes128gcm.json | tests/vectors/ | official upstream | tests/vectors/README.md |

## provenance categories

- local-generated: produced by this library (`env.txt`, `psk.txt`,
  `hybrid.txt`, `negative.txt`, and this `SUITE.md` manifest).
- independent hpke-rs/libcrux: sealed by hpke-rs with the libcrux backend,
  not by this library (`kat-base.txt`, `kat-hybrid.txt`). dependency versions
  are pinned in `Cargo.lock`.
- official upstream: the hpkewg JSON vector, do not edit
  (`pq-mlkem768-hkdfsha256-aes128gcm.json`).

## schema pointers

field formats, lengths, and per-file consumers are documented in
`tests/vectors/README.md`.
