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
- add a crypto inventory scan to ci — done
- run `cargo deny` and `cargo audit` in ci — done
- add msrv and stable toolchain matrix in ci — done
- document dependency update policy and rerun kat on every hpke bump — done
- add interop test against another hpke implementation — done (hpke-rs/libcrux)
- expand api tests with malformed enc lengths, oversized inputs, and export checks — done

## 0.4.0 — optional authentication

- add psk hpke mode — done (0.4.0)
- add auth hpke mode — not applicable to ml-kem (no authenticated encapsulation)
- add optional x25519mlkem768 hybrid mode (rfc 10024) behind a non-default feature — done (0.6.0, x-wing)
- add ml-dsa-65 signature helper behind a non-default feature — done (0.5.0)
- define a versioned suite negotiation format in spec.md — done (version + suite header)
- keep classical primitives out of every default path
- add vectors for each new mode and suite — partial (hybrid pinned; psk covered by tests)
- run a third-party security review before calling any mode stable

## 1.0.0 — stability

- freeze public api and commit to semver
- decide msrv policy and document it — done
- complete independent review or audit of the envelope layer (internal
  read-only review done in 0.9.0; external audit still pending)
- publish crate metadata and docs.rs build
- add release checklist and yank policy — done
- add api guardrails (semver-checks, public-api baseline, Send + Sync asserts) — done
  (`api.txt` is the baseline; regenerate it only for intentional api changes)
- rename `info`/`write_info` and `PrivateKey::as_bytes` before freezing — done (0.8.0)
- add `#[cfg_attr(docsrs, doc(cfg(...)))]` feature annotations — done (0.8.0)
- keep github in the workflow: push to origin, never force-push — active

## later

- optional libcrux backend behind a feature flag
- constant-time and allocation benchmarks (criterion benchmarks added in 0.6.2)
- formal checks for the envelope parser
- hardware-backed key storage integration examples
