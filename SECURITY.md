# security policy

## supported versions

- the latest `0.x` minor line is supported
- older lines and `0.1.x` are unsupported

### envelope compatibility

- an envelope sealed by a released 1.x with a given (version, suite) opens in
  later 1.x releases.
- removing read support for a wire version only happens in a major release,
  announced one minor ahead (this mirrors the policy in the draft tracking
  section of the spec).
- if opening an older envelope ever becomes risky, it may become an explicit
  opt-in instead of the default. no such opt-in exists today.
- before 1.0 there is no compatibility guarantee.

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

## msrv policy

the minimum supported rust version is 1.89 (edition 2024), verified with
`cargo check --all-features --all-targets` and `cargo test --all-features`.
an msrv bump is a minor release and is noted in the changelog. patch releases
keep the current msrv.

the hpke-rs interop test lives in a separate workspace member because that
dependency needs a newer toolchain.

## crypto misuse checklist

- never call a `*_with_rng` function twice with the same rng state; the rng is
  the only source of ephemeral and nonce uniqueness.
- bind the mode (base vs psk) and the application context in `info` or `aad`;
  the mode is not on the wire.
- treat `crypto` uniformly; never distinguish wrong key, bad tag, wrong aad or
  tampering in logs or responses.
- `export` is not authentication. call `open` first.
- `aad` is authenticated but not encrypted. keep it non-secret and stable.
- never log a `PrivateKey`, a `Psk` key, or seed bytes.
- use one suite per deployment and reject suites the build does not enable.

## secret inventory

zeroization is best-effort. the library wipes what it owns on drop and on the
error paths it controls, but the compiler may keep copies in registers or
stack slots, and the allocator may reuse freed pages without clearing them. a
wipe is not proof the bytes are gone from the process.

| secret | wiped by the library | caller's responsibility |
| --- | --- | --- |
| private seed (`PrivateKey`) | zeroized on drop | zeroize any copy taken with `as_seed` |
| `PrivateKey::seed_zeroizing` output | zeroized on drop; a copy | drop it promptly; do not copy it into a plain buffer |
| psk key | not owned, never wiped; `Psk` borrows it | zeroize the backing buffer |
| psk id | not wiped; bound into the key schedule | treat as non-secret; `Debug` prints it |
| `OwnedPsk` key and id | zeroized on drop (`Zeroizing` buffers); `Debug` redacts both (lengths only) | zeroize any copy taken with `key()` / `id()` |
| plaintext from `open` | not wiped (plain `Vec`) | zeroize it, or use `open_owned` |
| `open_owned` output | zeroized when the `Zeroizing` value drops | drop it promptly |
| `export` output | zeroized on error; left intact on success | zeroize the `out` buffer after use |
| inout buffers | on error the written plaintext region is zeroized | on success the plaintext in `out` is yours to wipe |
| text-encoded secret keys | `from_text` wipes its decode buffer | zeroize the `String` or buffer holding the encoded key |
| `to_text` secret output | not wiped | zeroize it, or prefer `to_text_secret` (zeroized on drop) |
| `parse_many` temporaries | zeroized intermediates | returned `PrivateKey`s are zeroized on drop; wipe any seed copy |
| armor input | not a secret: armor wraps envelopes only | none |

`Psk`'s `Debug` redacts the key but prints the id.

## supply chain

`cargo vet` runs in ci. its exemptions are **not audits**: they record trusted
versions, not reviewed code. see `supply-chain/README.md` for the critical
crates and the process to replace exemptions with imported audits.

## dependency updates

- dependencies stay at the latest compatible versions.
- every hpke or ml-kem bump is reviewed against its changelog.
- the full test suite, including upstream kat vectors and the hpke-rs interop
  test, is rerun on every bump.
- `cargo deny check` and `cargo audit` run in ci and before each release.
- known advisory: `proc-macro-error2` is unmaintained (RUSTSEC-2026-0173), a
  build-time transitive dependency with no fixed upgrade yet.

## what this protects

- confidentiality, integrity and post-quantum kem resistance for the
  envelope payload.
- no forward secrecy: a compromised recipient seed decrypts past envelopes.
- `export` does not authenticate the envelope. call `open` first.
- metadata is visible: version, suite and plaintext length, but no recipient
  identifier. see the spec.
- the kem is post-quantum; the symmetric layer is 128-bit.
- a wrong key and a tampered ciphertext both return `crypto`, so the error
  does not say which happened.

## trust boundary

- the boundary is the caller's process. wcp-core does no i/o and starts no
  runtime.
- suite ids are never reused; adding a suite is a reviewed code change with
  vectors, kat and a spec entry.
- any extension trait a caller adds is inside the caller's tcb, not a
  sandbox.
- there is no plugin or dynamic-loading mechanism.
- key custody (passphrase prompts, agent or plugin processes, key files at
  rest) belongs to the host. wcp-core deliberately has no agent or plugin
  mechanism.
- file metadata and path aliasing are outside the threat model.

## design notes

- no custom crypto; primitives come from hpke 0.15.2.
- no classical asymmetric defaults or fallbacks.
- no unsafe code, no panic on untrusted input, secrets zeroized on drop.
- tests include upstream pq vectors and a local envelope vector.
