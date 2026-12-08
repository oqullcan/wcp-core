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

## workflow

- a dependency update that changes versions makes `cargo vet --locked` fail
  until `cargo vet` is rerun and the new exemptions are reviewed.
- ci generates a fresh lockfile, so a newly published dependency version can
  fail the vet job even without a code change. run `cargo vet` locally,
  review the diff in `supply-chain/`, and commit it.
- prefer importing audits from trusted peers over adding exemptions:
  `cargo vet import <name> <url>`.
- when a critical crate gets a real audit, record it in `audits.toml` and
  remove its exemption.
