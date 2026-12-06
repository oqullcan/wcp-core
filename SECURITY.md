# security policy

## supported versions

- `0.2.x` — supported
- `0.1.x` — unsupported, empty template release

## reporting

do not open public issues for vulnerabilities. report privately to the
maintainer through the contact listed on crates.io, with a description, the
affected version and a minimal reproducer.

you should receive an acknowledgement within seven days. fixes are released
as a patch version when possible. details stay private until users have had
time to upgrade.

## scope

in scope: default suite, envelope parsing, key encoding, hpke composition.
out of scope: caller-provided context design, metadata hiding, replay handling,
and vulnerabilities in upstream dependencies before they are confirmed here.

## dependency updates

- dependencies stay at the latest compatible versions.
- every hpke or ml-kem bump is reviewed against its changelog.
- the full test suite, including upstream kat vectors and the hpke-rs interop
  test, is rerun on every bump.
- `cargo deny check` and `cargo audit` run in ci and before each release.
- known advisory: `proc-macro-error2` is unmaintained (RUSTSEC-2026-0173), a
  build-time transitive dependency with no fixed upgrade yet.

## design notes

- no custom crypto; primitives come from hpke 0.15.2.
- no classical asymmetric defaults or fallbacks.
- no unsafe code, no panic on untrusted input, secrets zeroized on drop.
- tests include upstream pq vectors and a local envelope vector.
