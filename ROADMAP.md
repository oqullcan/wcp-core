# roadmap

## 0.2.0 — done

- library-only post-quantum envelope api
- ml-kem-768 / shake128 / aes-gcm-128 default suite
- strict parsing, typed errors, zeroize, no unsafe
- upstream pq kat and local envelope vector
- spec.md, security.md, examples, local git commit
- publish blocked only on cargo login token

## 0.3.0 — portability

- keep `no_std + alloc` working on `wasm32-unknown-unknown` — done
- add an explicit `wasm` feature that documents caller-provided rng requirements — done
- add no-alloc path using hpke `inout` apis for embedded callers — done
- add inout interop with the alloc api — done
- add fuzz targets for `open` and `Envelope::parse` — done
- run `cargo deny` and `cargo audit` in ci — config done, local run pending
- add msrv and stable toolchain matrix in ci — done
- document dependency update policy and rerun kat on every hpke bump
- add interop test against another hpke implementation — done (hpke-rs/libcrux)
- expand api tests with malformed enc lengths, oversized inputs, and export checks

## 0.4.0 — optional authentication

- add psk and auth hpke modes behind explicit non-default features
- add optional x25519mlkem768 hybrid mode (rfc 10024) behind a non-default feature
- add ml-dsa-65 signature helper behind a non-default feature
- define a versioned suite negotiation format in spec.md
- keep classical primitives out of every default path
- add vectors for each new mode and suite
- run a third-party security review before calling any mode stable

## 1.0.0 — stability

- freeze public api and commit to semver
- decide msrv policy and document it
- complete independent review or audit of the envelope layer
- publish crate metadata and docs.rs build
- add release checklist and yank policy
- keep github out of the workflow; local commits and crates.io only

## later

- optional libcrux backend behind a feature flag
- constant-time and allocation benchmarks
- formal checks for the envelope parser
- hardware-backed key storage integration examples
