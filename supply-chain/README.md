# supply chain

`cargo vet` data lives here. **exemptions are not audits.** they only record
that a dependency is trusted without review, so `cargo vet` passing does not
mean the tree was reviewed.

## critical crates

these carry the security of the envelope. each one is currently covered by an
exemption only:

| crate | version | role |
| --- | --- | --- |
| `hpke` | 0.15.2 | hpke composition, envelope key schedule |
| `ml-kem` | 0.3.4 | ml-kem-768 kem |
| `x-wing` | 0.1.1 | x25519 + ml-kem-768 hybrid kem |
| `ml-dsa` | 0.1.2 | optional ml-dsa-65 signatures |
| `zeroize` | 1.9.2 | secret wiping |
| `aes-gcm` | 0.11.1 | aead |
| `sha3` / `shake` / `turboshake` | lockfile | shake kdf |
| `rand_core` / `getrandom` | lockfile | randomness |

`wcp-core` itself is `audit-as-crates-io = false`: it is the crate under
development, so it does not need an exemption on every release.

## imported audits

`cargo vet import` was run for `mozilla`, `google`, and
`bytecode-alliance`, in that order. each import was kept only because
`cargo vet --locked` still passed afterwards. together they fully audit 35
previously exempted non-critical crates (204 -> 169 exemptions); `cargo vet`
removed those exemptions itself, none were hand-edited.

no imported audit covers any critical crate above at its locked version
(`imports.lock` has no entry for them), so every critical crate remains
exemption-only. retry these three sources on dependency bumps before adding
new exemptions; remove a critical exemption only when an imported audit
actually covers that crate+version. after the dependabot crypto bump, the same
three imports were retried; `cargo vet` then minimized the exemption list to
the new locked versions automatically, including `ml-dsa 0.1.3` and
`module-lattice 0.2.7`. after the next crypto bump (`hpke 0.15.3`,
`hpke-rs 0.8.3`, `libcrux-p384 0.0.4`), the imports were retried first; the
new versions were not covered, so only their existing exemption versions were
advanced under the same criteria.

## known advisory noise

- `proc-macro-error2` 2.0.1 (RUSTSEC-2026-0173, unmaintained) enters only
  through the interop dev-dependency (`hpke-rs-libcrux` -> libcrux ->
  core-models -> hax-lib -> hax-lib-macros). it is a build-time proc macro,
  not shipped code, and no fixed upgrade exists yet. it comes in through the
  interop workspace member, so it is dev-only and not in the published crate
  graph. revisit when libcrux or `hax-lib` drops it.

## workflow

- a dependency update that changes versions makes `cargo vet --locked` fail
  until `cargo vet` is rerun and the new exemptions are reviewed.
- `Cargo.lock` is committed, so ci and local runs vet the exact same
  versions. dependabot updates the lockfile together with the manifests.
- prefer importing audits from trusted peers over adding exemptions:
  `cargo vet import <name> <url>`.
- when a critical crate gets a real audit, record it in `audits.toml` and
  remove its exemption.
