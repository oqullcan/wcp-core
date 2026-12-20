# wcp-core

<img src="cat.jpg" alt="Buz, the project cat" width="640">

[![crates.io](https://img.shields.io/crates/v/wcp-core.svg)](https://crates.io/crates/wcp-core)
[![docs.rs](https://docs.rs/wcp-core/badge.svg)](https://docs.rs/wcp-core)
[![license](https://img.shields.io/crates/l/wcp-core.svg)](#license)

post-quantum sealed envelopes for rust.

small, embeddable library. no runtime, no i/o, no global state. bring your own
rng and buffers; call `seal` and `open` on byte slices.

## quickstart

```sh
cargo add wcp-core
```

the [spec](https://github.com/oqullcan/wcp-core/blob/main/SPEC.md) is the
normative wire format and threat model.

## why

| property | value |
| --- | --- |
| kem | ml-kem-768, fips 203 |
| kdf | shake128 |
| aead | aes-gcm-128 |
| hpke | rfc 9180 + draft-ietf-hpke-pq-04 |
| classical defaults | none used (x-wing is a transitive dep of hpke) |
| hybrid | optional, non-default feature |

additive features, strict parsing, typed errors, zeroize on drop, no unsafe.

the default path uses no classical asymmetric crypto (no rsa, ecc, ed25519 or
x25519). the hybrid suite is transitional only and must be requested
explicitly.

an envelope is aead-bound: any change to the header, `enc`, `ct` or tag is
rejected at `open`.

without the private key, an envelope reveals only version, suite and length,
not which recipient key it was sealed to; there is no recipient identifier.

## performance

indicative medians from one linux x86_64 machine, release profile, criterion
`--quick`. numbers change with hardware, rust version and system load.

default suite (ml-kem-768 + shake128 + aes-gcm-128):

| operation | median |
| --- | --- |
| `keypair_from_ikm` | ~69 µs |
| `private_from_seed` | ~70 µs |
| `seal_with_rng` | ~85 µs |
| `open` | ~178 µs |
| `export` | ~178 µs |
| `parse` | ~7.5 ns |
| `seal_inout_with_rng` | ~85 µs |
| `open_inout` | ~178 µs |

hybrid suite (x-wing): `keypair_from_ikm` ~198 µs, `seal_with_rng` ~160 µs,
`open` ~356 µs.

`open` and `export` re-derive the expanded private key from the seed on every
call (about 70 µs here, the `private_from_seed` row). the expanded key is not
kept in memory; only the 64-byte (or 32-byte hybrid) seed lives in
`PrivateKey` and is zeroized on drop.

reproduce:

```sh
cargo bench --bench envelope -- --quick
cargo bench --bench envelope --features hybrid -- --quick
```

## docs

- [api docs](https://docs.rs/wcp-core) · [crates.io](https://crates.io/crates/wcp-core)
- [spec](https://github.com/oqullcan/wcp-core/blob/main/SPEC.md) — wire format and threat model
- [security](https://github.com/oqullcan/wcp-core/blob/main/SECURITY.md) — reporting and support policy
- [roadmap](https://github.com/oqullcan/wcp-core/blob/main/ROADMAP.md) — planned work
- [changelog](https://github.com/oqullcan/wcp-core/blob/main/CHANGELOG.md) — releases
- [contributing](https://github.com/oqullcan/wcp-core/blob/main/CONTRIBUTING.md) · [release](https://github.com/oqullcan/wcp-core/blob/main/RELEASE.md)
- [github](https://github.com/oqullcan/wcp-core) — source

`SPEC.md` is normative; for a release, use the immutable `spec/vX.Y.Z`
snapshot link when available instead of `main`.

## use

```rust
use wcp_core::{KeyPair, info, open, seal};

let keys = KeyPair::generate();
let ctx = info(b"myapp", b"record-1").unwrap();
let env = seal(&ctx, keys.public(), b"payload", b"aad").unwrap();
let plain = open(&ctx, keys.private(), &env, b"aad").unwrap();
assert_eq!(plain, b"payload");
```

`open` returns a plain `Vec<u8>`; use `open_owned` (or `open_psk_owned`, the
hybrid variants) when the plaintext should be zeroized automatically on drop.

keys can be derived from at least 32 bytes of ikm with `KeyPair::from_ikm`
(suite 1; 64 bytes recommended) or `hybrid::KeyPair::from_ikm` (suite 2; 32
bytes recommended), or rebuilt from a seed with `KeyPair::from_seed`. private
seeds are zeroized on drop.

## key management

there is no global keyring. use a dedicated key per task or context, and pass
keys explicitly to `seal` and `open`.

## psk mode

`seal_psk` and `open_psk` add a pre-shared key on top of the pq kem. the mode
is not encoded in the envelope, so bind it in `info` when mixing modes.

convention: use a fixed `info` prefix such as `wcp-psk-v1:<context>`, or
include a suite tag, so the psk-vs-base choice and the suite are always bound.
this is the library-scale analogue of age's labels: domain separation is the
caller's job, and a fixed prefix makes it hard to forget.

`Psk`'s `Debug` redacts the key but prints the id. treat the id as non-secret
and do not rely on `Debug` to hide the whole value.

## hybrid suite

with `--features hybrid`, suite `0x02` is available under `hybrid`: x-wing
(x25519 + ml-kem-768, draft-06). it is a non-default transitional option for
interop; the default path stays pure ml-kem. `hybrid-inout` enables the same
suite without `alloc`. pq and classical keys cannot be mixed: use one suite
per deployment and per envelope.

- base: `hybrid::seal`, `hybrid::seal_with_rng`, `hybrid::open`, `hybrid::export`
- psk: `hybrid::seal_psk`, `hybrid::seal_psk_with_rng`, `hybrid::open_psk`,
  `hybrid::export_psk`
- no alloc (`hybrid-inout`): `hybrid::seal_inout_with_rng`, `hybrid::open_inout`,
  `hybrid::export` (`export_psk` stays alloc-only)

`hybrid::export` authenticates neither `enc` nor `ct`; use
`hybrid::export_authenticated` (or call `hybrid::open` first) when the envelope
is untrusted.

as in base mode, the psk mode is not encoded in the envelope; bind it in
`info` when mixing modes.

## signatures

with `--features sig`, ml-dsa-65 (fips 204) is available through `sig::KeyPair`
and its `sign`/`sign_with_context` methods, plus the free functions `verify` and
`verify_with_context`. it is off by default.

## text keys

with `--features text`, keys can be written as text: `PublicKey::to_text` /
`from_text` and `PrivateKey::to_text` / `from_text`, plus `*_into` buffer
variants. public keys are lowercase `wcp1...`, secret keys uppercase
`WCP-SECRET-KEY-1...`; the payload carries a format version, the suite and the
raw key or seed. raw bytes stay canonical. post-quantum keys are long, so the
bech32 error detection is weaker than its usual 90-character guarantee. the
checksum is typo detection only and must never gate trust or key selection;
what makes decoding safe is the exact length, format version, suite byte and
the key's own structural validation, all checked after the checksum. the
canonical case is required: lowercase public keys, uppercase secret keys;
any other case, mixed or uniform, is rejected.

key prefixes, elided with `[...]` when long:

- `wcp1...` - public key (lowercase)
- `WCP-SECRET-KEY-1...` - secret key (uppercase)

## armor

with `--features armor`, `armor_into` / `dearmor_into` wrap an envelope in a
pem-like block (`-----BEGIN WCP ENCRYPTED FILE-----`), and `to_armor` /
`from_armor` are the allocating helpers. armor is explicit: the library never
auto-detects it, so dearmor before parsing. armor covers envelopes only, not
key storage. on error `dearmor_into` zeroes the decoded prefix; bytes past it
are untouched. do not use `out` after an error.

## no alloc

with `--no-default-features`, use `seal_inout_with_rng` and `open_inout`. the caller
provides the output buffer, an aad scratch buffer and an rng. `info_into`
builds hpke info without allocating. see [the inout example](https://github.com/oqullcan/wcp-core/blob/main/examples/inout.rs).

wasm uses `--no-default-features --features wasm` and a caller-provided rng.
the default `std` features do not build for `wasm32-unknown-unknown`.

## wire format

see [spec](https://github.com/oqullcan/wcp-core/blob/main/SPEC.md), which is
normative.

## features

- `std` (default): alloc plus getrandom for the system-rng helpers.
- `alloc`: heap APIs such as `seal_with_rng`, `open`, `info` and `Psk`.
- `wasm`: alias for `alloc`, for wasm32 builds; the caller supplies the rng.
- `sig`: optional ML-DSA-65 signatures.
- `hybrid`: optional X-Wing (X25519 + ML-KEM-768) suite, including its alloc
  APIs; enables `hybrid-inout`.
- `hybrid-inout`: the X-Wing suite's inout, export and key APIs without
  `alloc`.
- `text`: bech32 text encoding for keys (`wcp1...`, `WCP-SECRET-KEY-1...`).
- `armor`: pem-like armor for envelopes, with no-alloc buffer variants.

no feature adds classical asymmetric crypto to the default path. hpke's
mlkem feature still pulls x-wing (and therefore x25519-dalek) in transitively
even when `hybrid` is off.

## when to use, when not to use

use it for:

- small records and key wrapping
- long-lived secrets
- small data that needs post-quantum protection against
  harvest-now-decrypt-later

do not use it for:

- large files or streaming encryption
- channel encryption
- cases that need sender authentication (base mode has none)
- interoperability, because the wire format depends on drafts
- regulated production until an external review exists

## migrating from age/rage

rough mapping:

| age/rage | wcp-core |
| --- | --- |
| `Recipient` | `PublicKey` |
| `Identity` | `PrivateKey` |
| plugin passphrase or second factor | `Psk` |

a plugin's passphrase or second factor becomes the `Psk` key, with the plugin
name or slot as its id. there is no trial decryption: age/rage headers can list
many recipients, but this envelope carries no recipient identifier, so the
caller must already know which key to open with.

### key custody

age has no ssh-agent support and delegates custody to plugins or the cli.
wcp-core has no ssh or agent path, no recipient hint in the envelope and no
trial decryption, so a passphrase-gated lazy unlock like age's is impossible by
design: the only key test is running `open`. `-i`-style discovery, plugin
custody and ssh keys have no counterpart, while a plugin passphrase or second
factor maps to `Psk`.

## limitations

- no independent security audit has been done. trust rests on 0.x
  dependencies such as `hpke`, `x-wing` and `ml-dsa`.
- the base standard is `draft-ietf-hpke-pq-04`. the wire format may change
  with the draft.
- the hybrid suite is X-Wing draft-06; it is not byte-compatible with
  rfc 10024.
- no streaming: a message is held in memory and processed in one aead call.
  not suitable for large files.
- no sender authentication in base mode. the `sig` feature is separate and
  not bound to the envelope.
- metadata hiding, replay protection, multi-recipient encryption and key file
  formats are out of scope.
- no official hpkewg vector for suites `0x01` or `0x02`; hpke-rs/libcrux
  second-implementation vectors exist in `tests/data/kat-*.txt`, and local
  vectors pin the framing.
- ciphertext length reveals plaintext length; no padding is applied.
- the envelope reveals version, suite, and plaintext length.
- the observer view is collected in the metadata table in the
  [spec](https://github.com/oqullcan/wcp-core/blob/main/SPEC.md).
- `export` does not authenticate the envelope. call `open` first.
- the default is pq-only; hybrid is optional.
- no forward secrecy: a compromised recipient seed decrypts past envelopes.
- the kem is post-quantum; the symmetric layer (aes-gcm-128, shake128) is
  128-bit classical security.
- envelope compatibility (1.x envelopes open in later 1.x, removal only in a
  major release, no guarantee before 1.0): see the
  [security policy](https://github.com/oqullcan/wcp-core/blob/main/SECURITY.md).

v1 signatures are frozen for the 1.0 line: `open` and `open_psk` keep
returning a plain `Vec<u8>`. if you want the plaintext wiped on drop, use
`open_owned` or `open_psk_owned` instead; any new breaking secret-api
change waits for a major release or a new wire version.

post-quantum confidentiality and integrity only. no anonymity claim. see the
[security policy](https://github.com/oqullcan/wcp-core/blob/main/SECURITY.md).

## troubleshooting

- powershell/utf-16 mangling: windows powershell `>` redirection and some
  cmdlets write utf-16 with a bom, and piped text may be re-encoded. the
  parsers expect utf-8, so keys or armor fail as `bad key` / `bad armor`.
  detect a bom (`ff fe`, `ef bb bf`) or interleaved nul bytes, then re-encode
  to utf-8 without a bom (`Set-Content -Encoding utf8NoBOM`, or
  `iconv -f utf-16 -t utf-8`).
- crlf-mangled input: editors and file transfers add `\r\n`. text keys are
  line-oriented, so strip the `\r` (`dos2unix`, or `tr -d '\r'`) first.

## host responsibilities

the library only sees byte slices. the embedding application owns:

- file identity and aliasing: symlink and hard-link checks, and overwrite
  policy. compare platform identity (inode and device on unix, volume and
  file id on windows), never paths, to decide whether two paths are the same
  file.
- permissions: unix mode bits and umask. on windows `0600` is advisory; set
  acls instead.
- output handling: create the target lazily on the first write, never on
  failure. flush even for empty plaintext, close with checked errors, or use
  a temp file plus rename. decide the overwrite policy up front.
- durable writes: write a temporary file, fsync it, atomically replace the
  target, then fsync the directory. a rename is atomic but not durable by
  itself.
- partial output: on error remove the temporary file and never leave a
  truncated secret.
- archive extraction: when unpacking decrypted archives, reject absolute
  and `..` member paths (enclosed-name style), not just a stripped leading
  `/`.
- terminal detection: `isatty` on unix; `CONIN$`/`CONOUT$` and vt mode on
  windows.
- terminal output predicate: buffer the output first, then require valid
  utf-8, no control chars (`Cc`) except `\n`, `\r` and `\t`, and no
  bidi/format chars (`Cf`, e.g. U+202A..U+202E, U+2066..U+2069). cap text
  output on a tty with an explanatory marker, but never truncate key
  material. buffer when both input and output are ttys. grow the zeroizing
  buffer without leaving copies (a `Vec` realloc can). refuse to write
  binary ciphertext or key material to a terminal unless the user explicitly
  asked for it.
- stdin: allow at most one `-` across plaintext, recipient files and
  identity files; read it once, cap the size, and reject trailing data.
- input caps: the host limits below are outer bounds. text key and recipient
  files 16 MiB, per-line 8 KiB, pem-style keys 16 KiB, armor sniff window 1024
  bytes. the library itself caps text key input at 64 KiB total and 4096 bytes
  per line (`src/text.rs`). reject over-size input by reading `N+1` bytes,
  never by truncating.
- text input: strip crlf, and beware powershell mangling headers (bom,
  re-encoding, `>` redirection writing utf-16).
- key files: skip `#` and empty lines, validate utf-8 on each non-comment
  line, report line numbers but never line contents, and keep secret lines in
  zeroizing buffers.
- error-message hygiene: abbreviate long key or recipient strings by
  character boundary (e.g. 40 leading + 10 trailing), and never echo file
  lines.
- passphrase entry and derivation: prefer a pinentry program if available;
  otherwise read from `/dev/tty`, or stdin only if it is a tty
  (`CONIN$`/`CONOUT$` on windows). disable echo, strip only a trailing
  `\r\n`, cap the length (e.g. 1 MiB) and cap the prompt with a timeout.
  sanitize prompt text (control chars to U+FFFD except `\n` and `\t`).
  prompt only after the envelope parses and the suite is enabled; empty
  input autogenerates on encrypt and cancels on decrypt; compare a
  confirmation prompt in constant time. cap retries and the kdf work factor
  on both encrypt and decrypt. a wrong passphrase is indistinguishable from
  a wrong key.
- zeroizing caller-held plaintext and seed buffers.

## license

mit or apache-2.0.
