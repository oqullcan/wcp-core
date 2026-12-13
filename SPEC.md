# envelope spec

## document status

this document specifies wire version `0x01`. the document itself is pre-1.0:
its text may change, and only the wire format described here is normative. a
document revision is not a wire version or suite: editing this file does not
change `version` or `suite`, and a new wire version or suite needs its own
registry entry. every normative change lands with vectors and a `CHANGELOG.md`
entry in the same change (see `CONTRIBUTING.md`). for compatibility
purposes, the compatibility surface is `api.txt`: the items listed
there, including the public module paths (`env`, `key`, `err`,
`hybrid`, `sig`, `text`, `armor`). spec snapshots are tagged
`spec/vX.Y.Z` at release commits.

for the 1.0 line, v1 signatures are frozen: in particular `open` and
`open_psk` keep returning `Vec<u8>`, and callers who want
drop-zeroization use `open_owned` / `open_psk_owned`. a new breaking
secret-api change lands only in a major release or a new wire version
decision.

## conventions

the key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted
as described in rfc 2119 and rfc 8174. lowercase forms are not normative.

notation:

- `a | b` is byte concatenation.
- `len(x)` is the length of `x` in bytes, a decimal integer unless stated.
- `n` is the plaintext length.
- multi-byte integers are big-endian (network order); single bytes are as-is.
- `0x` prefixes hexadecimal. lengths are bytes, never bits.

constants:

- `HEADER_LEN = 2`: `version | suite`.
- `TAG_LEN = 16`: the aes-gcm-128 tag at the end of `ct`.
- `enc_len(suite)`: `1088` for suite `0x01`, `1120` for suite `0x02`.

grammar (abnf-style, `%xNN` is one byte):

```text
envelope = version suite enc ct
version  = %x01
suite    = %x01 / %x02
enc      = 1088OCTET / 1120OCTET      ; by suite
ct       = nOCTET tag
tag      = 16OCTET

public-key     = "wcp" "1" data 6checksum
secret-key     = "WCP-SECRET-KEY-" "1" data 6checksum
data           = format-version suite key-bytes
format-version = %x01
checksum       = 6bech32-char         ; bech32 (bip-173), not bech32m

armor = begin LF *(base64-line LF) end [LF]
begin = "-----BEGIN WCP ENCRYPTED FILE-----"
end   = "-----END WCP ENCRYPTED FILE-----"
```

bech32 uses the `qpzry9x8gf2tvdw0s3jn54khce6mua7l` charset and the separator is
the last `1`. public keys are lowercase, secret keys uppercase; mixed case is
rejected. armor lines are at most 64 columns of standard base64 (rfc 4648,
with padding). see `src/text.rs` and `src/armor.rs` for the exact encoders.

## version and suite

- version: `0x01`
- suite `0x01`: ml-kem-768 / shake128 / aes-gcm-128 (default)
- suite `0x02`: x-wing (x25519 + ml-kem-768) / shake128 / aes-gcm-128
  (only with the non-default `hybrid` feature)

other versions and suites are rejected. a caller can only open the suites it
has enabled; the default build rejects suite `0x02` with `bad suite`.

pq and classical keys cannot be mixed: use one suite per deployment and per
envelope.

## parsing

a decoder processes bytes in this order and MUST reject, never truncate:

1. `len >= HEADER_LEN`
2. `version == 1`, else `bad version`
3. `suite` is known, else `bad suite`
4. `len >= HEADER_LEN + enc_len(suite) + TAG_LEN`
5. `enc` is `enc_len(suite)` bytes, `ct` is the rest

the version byte governs the framing. check it before interpreting the
suite: under an unknown version return `bad version`, not `bad suite`. within
version `0x01`, suites are additive: they change algorithms and `enc` length,
not the layout.

parsing is structural: a suite that is compiled in is parsed even if the
caller only intends to use another one. enabling a suite feature (for
example `hybrid-inout`) therefore widens what `Envelope::parse` accepts for
every user of the same build, because cargo features are additive and can be
enabled transitively. `open` still decides which suites it will actually
process.

strictness is deliberate. age-style decoders ignore unknown stanzas, carry an
`unsupported` marker and grease new syntax, and report plugin errors per
index. none of that applies here: this is a single-recipient envelope whose
header is bound into the aead, and unknown versions or suites are rejected
before any crypto runs. do not reintroduce leniency for forward
compatibility; add a version or suite instead.

## suite registry

| id | suite | hpke kem/kdf/aead |
| --- | --- | --- |
| `0x00` | invalid | - |
| `0x01` | ml-kem-768 / shake128 / aes-gcm-128 | `0x0041` / `0x0010` / `0x0001` |
| `0x02` | x-wing / shake128 / aes-gcm-128 (`hybrid`) | `0x647a` / `0x0010` / `0x0001` |
| `0x03-0x7f` | unassigned | - |
| `0x80-0xff` | in-tree experimental | - |

- an id is never reused or reassigned.
- ids are global across versions. a future version does not redefine an
  existing id; it uses new ones.
- experimental suites stay behind a feature until promoted (see suite
  lifecycle). the wcp suite byte is separate from the hpke ids above and is
  never derived from them.

there is no plugin or third-party suite mechanism. `Suite` is private to the
crate, and `0x80-0xff` is reserved for in-tree experiments, not for external
registration. a new suite ships as a crate feature in this repository, with
vectors, kat and a spec entry, because custom crypto is forbidden.

version registry:

- `0x00`: invalid; never assigned.
- `0x01`: current; the format in this document.
- `0x02-0xff`: unassigned. a new version uses a new id and its own registry
  entry, and does not redefine an existing suite id.

## label registry

- wcp-core owns no label strings by default. `info` is caller-chosen:
  `len(prefix as u16 big endian) | prefix | context`, injective because the
  prefix length is explicit. `aad` is `version | suite | caller_aad`. the
  library's own namespaces are the bech32 hrps `wcp` / `wcp-secret-key-`, the
  armor markers, and the envelope version and suite bytes.
- applications SHOULD register their `info` prefixes, in the spirit of age's
  `age-encryption.org/...` namespaces: `wcp/v1/seal`, `wcp/v1/psk`,
  `wcp/v1/export`, `wcp/v1/hybrid/seal`. a new use gets a new prefix, and a
  prefix is never reused. `info_into` is the canonical builder.
- `info` must also encode the suite and the mode when an application uses
  default and hybrid, or base and psk, with the same keys. the envelope does
  not carry the mode, and the text hrps are suite-agnostic. `export` ignores
  `aad`, so its exporter context must be mode- and suite-qualified too.
- the envelope wire `version` and the text `format-version` are separate
  registries. a change in one never implies a change in the other.
- `KeyPair::from_ikm` has no domain label: the ikm must be protocol-unique.
  do not reuse the same ikm in another protocol.

## bytes

```text
version | suite | enc       | ct
1       1       1088        n+16
1       2       1120        n+16
```

`enc` is the hpke encapsulated key. `ct` is aead ciphertext plus a 16-byte tag.
the enc length is determined by the suite byte, then the total length is
checked.

## key encoding

- suite 1 public key: 1184 bytes, ml-kem-768 encapsulation key.
- suite 1 private key: 64-byte seed, zeroized on drop.
- suite 2 public key: 1216 bytes, x-wing encapsulation key.
- suite 2 private key: 32-byte seed, zeroized on drop.

lengths are checked before parsing. malformed keys return `bad key`.

text prefixes: `wcp1...` (public) and `WCP-SECRET-KEY-1...` (secret).
documentation elides long keys as `wcp1[...]` / `WCP-SECRET-KEY-1[...]`; the
`[...]` is not part of a valid key.

only the seed is stored. `open` and `export` expand it into the full private
key on every call and drop the expansion afterwards. this costs about 70 µs
per call for suite 1 and avoids keeping expanded key material resident.

upstream zeroization is verified in hpke 0.15.2:
- ml-kem: `kem/mlkem.rs:47` implements `ZeroizeOnDrop`, backed by
  `ml_kem::DecapsulationKey` (`ml-kem 0.3.4/src/decapsulation_key.rs:173`).
- x-wing: the private key wraps `x_wing::DecapsulationKey`, whose `Drop`
  zeroizes the seed (`x-wing 0.1.1/src/lib.rs:245`) and which implements
  `ZeroizeOnDrop` (line 286); hpke enables its `zeroize` feature.
`KeyPair::from_ikm` requires at least 32 bytes and returns `bad length`
otherwise. use uniformly random ikm at least as long as the private seed:
64 bytes for suite 1, 32 bytes for suite 2.

## context and aad

```text
info = len(prefix as u16 big endian) | prefix | context
aad  = version | suite | caller_aad
```

`info` binds the application and use case. `aad` binds the header, so tampering
with version or suite breaks decryption. `info` is capped at `u16::max` bytes
by policy, even though hpke itself accepts longer values.

## operations

- `seal`: hpke base mode setup, then `seal(pt, aad)`, then emit the envelope.
- `open`: parse header, hpke base mode setup, then `open(ct, aad)`.
- `export`: hpke exporter with caller context.

`export` does not authenticate the envelope: it ignores the ciphertext and
tag, so a tampered envelope or wrong key yields a different secret instead of
an error. it also does not validate the envelope's mode or psk, so exporting a
psk envelope in base mode (or with the wrong psk) succeeds with a different
secret. call `open` first when authenticity matters, and never use export as
a substitute for it. `export_authenticated` opens the envelope first and is the
safe variant for untrusted input.

the export output buffer: an `out` longer than `u16::MAX` is rejected with
`bad_length` before anything is written (the buffer is untouched). if the hpke
exporter itself fails, `out` is zeroed. either way `out` must not be used after
an error.

base mode gives no sender authentication.

## psk mode

`seal_psk` and `open_psk` use hpke psk mode with a caller-provided `Psk`
(key and id). key and id must be non-empty, and the key must carry at least
32 bytes of entropy. a key or id longer than `u16::MAX` is `bad_length` and is
checked first; an invalid bundle, an empty field or a key under 32 bytes is
`bad_psk`.

the mode is not encoded in the envelope. bind the mode in `info` or `aad` when
an application mixes modes. opening with the wrong mode, key or id fails with
`crypto`.

auth mode is out of scope for ml-kem, which does not support authenticated
encapsulation.

## hybrid suite

with the `hybrid` feature, `hybrid::seal`, `hybrid::open` and `hybrid::export`
use suite `0x02`. `hybrid-inout` enables the same suite for the inout, export
and key apis without `alloc`; `hybrid` implies it. the kem is x-wing: x25519
combined with ml-kem-768, using the variant that rejects non-contributory
x25519 input.

`hybrid::export` authenticates neither `enc` nor `ct`; `hybrid::export_authenticated`
opens first when authenticity matters. `export_psk` stays alloc-only.

this is x-wing as implemented by hpke 0.15.2 (draft-connolly-cfrg-xwing-kem-06,
kem id `0x647a`), not rfc 10024's X25519MLKEM768 combiner. both combine
x25519 with ml-kem-768 but they are not byte-compatible. interop requires the
same kem and draft on both ends.

the hybrid suite is not a default path. it exists for interop during a
migration and must be requested explicitly. the default remains pure ml-kem.

## signatures

the optional `sig` feature exposes ml-dsa-65 (fips 204): `sig::KeyPair` with
the `sign` and `sign_with_context` methods, plus the free functions `verify` and
`verify_with_context` (context at most 255 bytes). it is off by default and
independent of the envelope. use it to authenticate senders outside the
envelope.

### signature pattern (recommended, not enforced)

encrypt-then-sign: seal the payload, then sign a length-prefixed encoding of
`(info, recipient public key, aad, envelope)` with the fips 204 context string
`"wcp-core signed envelope v1"` (`sign_with_context` / `verify_with_context`).
the receiver verifies before calling `open`. see `examples/signed.rs`.

why: the signature can be checked without decrypting, binding the recipient
key and aad prevents re-wrapping and context confusion, and the context string
domain-separates the signature from other protocols that use the same key.

the verifying key must come from a trusted source, never from the message.

known risks:

- signature stripping: the application must require a signature.
- re-encryption: an attacker can re-seal the payload to another key unless
  the recipient key is signed.
- cross-protocol reuse of the same signing key: only separated when the caller
  uses the context variants with a unique context. plain `sign`/`verify` use
  an empty context and provide no separation.
- a signature does not make `export` or unauthenticated decryption safe.

## no alloc

`seal_inout_with_rng` and `open_inout` perform the same operations with caller-provided
buffers. `aad_buf` must be exactly `2 + len(aad)` bytes and receives the header
prefix. `info_into` builds `info` into a caller-provided buffer. the wasm
feature is an alias for `alloc`; randomness always comes from the caller when
`getrandom` is disabled.

## randomness

- `*_with_rng` takes a fresh CSPRNG stream. deterministic rngs are for kat
  and tests only: the same seed repeats the hpke encapsulation.
- `rand_core::CryptoRng` is infallible: a failing rng aborts inside the rng.
  the `std` helpers use `getrandom` and panic if it fails.
- never reuse a seed across envelopes or key generations.

## errors

`Error::code()` is stable and can be matched on. `Error::to_string()` is for
humans and may change.

| code | condition | message |
| --- | --- | --- |
| `bad_version` | envelope version is not `0x01` | `bad version` |
| `bad_suite` | suite id is unknown to this build | `bad suite` |
| `bad_length` | buffer, key, info, psk key or id longer than `u16::MAX`, or export length is wrong | `bad length` |
| `too_large` | envelope plaintext would exceed a caller-provided cap | `too large` |
| `bad_key` | key bytes are malformed | `bad key` |
| `bad_armor` | armor text is malformed: markers, line length, charset, padding, trailing bits or trailing data | `bad armor` |
| `bad_psk` | psk bundle is invalid (empty key or id), or the key is under 32 bytes | `bad psk` |
| `bad_signature` | ml-dsa signature verification failed | `bad signature` |
| `crypto` | open or seal failed: wrong key, bad tag, wrong aad or tampering, merged on purpose | `crypto error` |

`is_authentication()` is true for `crypto` and `bad_signature`. it is
conservative: true means the failure may be an authentication failure, not
that it is one. `crypto` also covers hpke errors with no more specific variant
(message limit, validation, encap and decap), so it can be true for
non-authentication failures. false means the code is never an authentication
failure.

no panic on untrusted input: envelope, key, info and psk lengths are checked
before they reach hpke.

## limits

| item | cap |
| --- | --- |
| `info` | `u16::MAX` bytes |
| psk key | `u16::MAX` bytes |
| psk id | `u16::MAX` bytes |
| public key (suite 1 / 2) | 1184 / 1216 bytes |
| private seed (suite 1 / 2) | 64 / 32 bytes |
| `enc` (suite 1 / 2) | 1088 / 1120 bytes |
| tag | 16 bytes |
| header | 2 bytes |

- envelope length is attacker-controlled. `open` allocates proportionally to
  the envelope, `seal` to the plaintext; use the inout api for bounded memory.
- the `u16` caps are wire limits, not recommended sizes. use a 32-byte psk key
  and short ids and contexts.

## threat model

provides confidentiality, integrity and post-quantum kem resistance.
the kem is post-quantum; the symmetric layer is aes-gcm-128 and shake128,
i.e. 128-bit classical security.
does not hide metadata, does not provide anonymity, and does not authenticate
the sender. traffic analysis and replay handling belong to the caller.
no forward secrecy: compromise of the recipient private seed decrypts every
previously recorded envelope for that key.

integrity is aead-bound and non-malleable: any change to the header, `enc`, `ct`
or tag is rejected at `open`.

without the private key an envelope reveals only version, suite and length,
not which recipient key it was sealed to; there is no recipient identifier.

## security considerations

`SECURITY.md` is normative for the security policy; this section records the
properties an implementation must preserve.

- merged aead errors: `open` returns one `crypto` for wrong key, bad tag, wrong
  aad and tampering, so it is not a decryption oracle by itself. do not
  reintroduce a distinction through logs, timing, exit codes or different
  responses, and do not expose `export` output as an oracle: an attacker who
  can test many guesses against a partition can still mount a partitioning
  oracle attack if any such side channel exists.
- seed and key reuse: never reuse an ikm, seed or rng stream across envelopes
  or key generations. `*_with_rng` is the only source of ephemeral and nonce
  uniqueness, and deterministic rngs are for kat and tests only. `KeyPair::from_ikm`
  needs uniformly random ikm at least as long as the private seed.
- `export` is not authentication: it ignores the ciphertext and tag and does
  not validate mode or psk. call `open` first when authenticity matters.
- info domain separation: `info` is caller-chosen and never transmitted. use a
  unique, fixed value per application and protocol; an empty or generic `info`
  collides with any other hpke protocol using the same keypair. a prefix such
  as `wcp-psk-v1:<context>` also binds the psk-vs-base choice and the suite.
- input size: the allocating apis size their work by the envelope, which is
  attacker-controlled. before opening an untrusted envelope, check
  `bytes.len()` (or `Metadata::total`) against a cap you chose.
- no forward secrecy: a compromised recipient seed decrypts past envelopes for
  that key; rotate keys if that matters.
- metadata leakage: version, suite and plaintext length are visible, and there
  is no recipient identifier or anonymity. replay handling is the caller's.
- 128-bit classical symmetric security: the kem is post-quantum but the
  symmetric layer is aes-gcm-128 and shake128. do not claim more than 128-bit
  classical security for confidentiality or integrity.
- draft dependency: hpke-pq and x-wing are drafts. their wire format may
  change, and interop requires the same draft and kem on both ends. before 1.0
  a version or suite change may drop old envelopes in any minor release.
- ml-kem implicit rejection: decapsulation never fails at setup. with a wrong
  private key ml-kem returns a pseudorandom shared secret, so the error
  surfaces only at `open` when the aead tag check fails, as `crypto`. do not
  expect a key-check error at setup.
- multi-key aead: any key may be tried and the aead decides. `open` merges
  wrong key, bad tag, wrong aad and tampering into one `crypto` so it is not a
  key- or decryption oracle. the exact-size caps (`enc_len` by suite, 16-byte
  tag, 2-byte header) reject malformed input before crypto, which bounds the
  work and keeps length checks from leaking which check failed.
- suite `0x02` includes x25519: x-wing is x25519 + ml-kem-768, so the suite
  carries a classical component even though the kem as a whole is
  post-quantum. treat it as transitional interop only.

## what an observer sees

all of this is visible without any key:

| bytes | content |
| --- | --- |
| 0-1 | version and suite (suite `0x02` shows hybrid is in use) |
| 2 .. 2+enc | `enc`: fixed random 1088 bytes (suite 1) or 1120 (suite 2), no recipient identifier |
| rest | `ct`: exactly plaintext length + 16 bytes |

- no recipient public key or tag appears in the envelope.
- the length of `ct` reveals the plaintext length.

## design notes

- the header is bound into the aead aad, so a separate header mac is not
  needed.
- hpke owns the key schedule and its domain separation; the suite byte is
  authenticated as part of the header.
- classic asymmetric crypto stays out of the default path. hybrid support is
  a non-default option (`hybrid` feature) for transition interop.
- the kem is post-quantum; the symmetric layer is 128-bit.

## draft tracking

- `draft-ietf-hpke-pq`: hpke 0.15.2 follows `-04`; the current draft is
  `-05` (6 july 2026). kem ids are unchanged (`0x0041` ml-kem-768,
  `0x647a` mlkem768-x25519).
- x-wing: `draft-connolly-cfrg-xwing-kem-06`, kem id `0x647a`, as implemented
  by hpke 0.15.2 / x-wing 0.1.1.

when a draft changes the wire format:

- bump `VERSION` for envelope framing changes.
- add a new `SUITE` value for algorithm or key-schedule changes.
- how long old envelopes stay readable:
  - before 1.0: no guarantee. a version or suite change may drop old
    envelopes in any minor release, noted in the changelog.
  - from 1.0: an envelope sealed by a released 1.x with a given (version,
    suite) opens in later 1.x releases. removing read support for a wire
    version only happens in a major release, announced one minor ahead in
    the roadmap and changelog.
- update the kat vectors and the changelog in the same change.

## suite lifecycle

a suite moves through these stages. this is policy, not a promise of dates.

1. experimental: behind a feature, with vectors, and not the default.
2. default: remains the default for at least one minor release.
3. deprecated: the superseded api is marked as such, but still works.
4. removed: only after the support window in "draft tracking".

decryption support stays longer than encryption: a suite may stop sealing
before it stops opening old envelopes.

## standards alignment

- fips 203 — ml-kem-768
- fips 204 — ml-dsa, optional behind the `sig` feature and not used by the envelope
- rfc 9180 — hpke
- draft-ietf-hpke-pq-04 — pure pq kem extension

## vectors

| file | pins | provenance |
| --- | --- | --- |
| `tests/vectors/pq-mlkem768-hkdfsha256-aes128gcm.json` | hpke suite `0x41/0x01/0x01` (ml-kem-768, hkdf-sha256, aes-gcm-128), base mode; the ml-kem-768 and aes-gcm-128 composition | upstream official: hpkewg/hpke-pq `test-vectors.json`, appendix a.2 of `draft-ietf-hpke-pq-05` |
| `tests/data/env.txt` | suite `0x01` envelope framing for the default suite, fixed ikm and rng | local, generated by this library |
| `tests/data/hybrid.txt` | suite `0x02` envelope framing and the exact hybrid envelope bytes, fixed ikm and rng | local, generated by this library |
| `tests/data/psk.txt` | suite `0x01` psk-mode envelope, fixed ikm, psk and rng | local, generated by this library |
| `tests/data/kat-base.txt` | suite `0x01` seal/open bytes from a second implementation | independent: hpke-rs 0.8.1 with the libcrux backend |
| `tests/data/kat-hybrid.txt` | suite `0x02` seal/open bytes from a second implementation | independent: hpke-rs 0.8.1 with the libcrux backend |

the text-vector schema is checked by `tests/vector_schema.rs`; field names,
provenance and known gaps are documented in `tests/vectors/README.md`.

## references

- rfc 2119 / rfc 8174: key words for requirement levels.
- rfc 9180: hybrid public key encryption (hpke).
- draft-ietf-hpke-pq-04: post-quantum kems for hpke. hpke 0.15.2 follows
  `-04`; `draft-ietf-hpke-pq-05` is current.
- fips 203: ml-kem. fips 204: ml-dsa.
- rfc 10024: X25519MLKEM768, a different combiner from x-wing.
- draft-connolly-cfrg-xwing-kem-06: x-wing kem, kem id `0x647a`.
- rfc 4648: base64, used by armor.
- bip-173: bech32, used by the key text encoding.
