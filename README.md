# wcp-core

post-quantum sealed envelopes for rust.

small, embeddable library. no runtime, no i/o, no global state. bring your own
rng and buffers; call `seal` and `open` on byte slices.

## default suite

- kem: ml-kem-768 (fips 203)
- kdf: shake128
- aead: aes-gcm-128
- hpke: rfc 9180 + draft-ietf-hpke-pq-04

no classical asymmetric crypto in the default path. no hybrid fallback.

## use

```rust
use wcp_core::{KeyPair, info, open, seal};

let keys = KeyPair::generate();
let ctx = info(b"myapp", b"record-1");
let env = seal(&ctx, keys.public(), b"payload", b"aad").unwrap();
let plain = open(&ctx, keys.private(), &env, b"aad").unwrap();
assert_eq!(plain, b"payload");
```

keys can be derived from ikm with `KeyPair::from_ikm`, or rebuilt from a seed
with `KeyPair::from_seed`. private seeds are zeroized on drop.

## wire format

see `SPEC.md`.

## scope

post-quantum confidentiality and integrity. the library does not hide metadata
and makes no anonymity claim. see `SECURITY.md`.

license: mit or apache-2.0.
