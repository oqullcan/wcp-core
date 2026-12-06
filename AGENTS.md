# AGENTS.md — wcp-core

## purpose
wcp-core is a general-purpose, embeddable post-quantum sealed-envelope library
for rust. it is not a chat or messaging protocol. it exposes pure byte-slice
apis that any project can call.

## language & style
- all project text in english: readme, spec, docs, commits, identifiers.
- in-code comments and doc comments: lowercase, short, minimal. no long prose.

## scope
- phase 1 (0.2.0): library + tests + kat + spec.md + security.md + crates.io metadata. no binary.
- phase 2: no_std/wasm, fuzz, ci matrix. not in 0.2.0.

## layout & naming
- short lowercase filenames, flat tree, max depth 2.
- no "wcp" prefix inside src/, tests/ or examples/.
- plain type names: key, envelope, error, suite.
- crate path is wcp_core; labels appear once in readme, nowhere else.

## non-negotiables
1. pq-only defaults: ml-kem-768 + shake128 + aes-gcm-128, rfc 9180 / draft-ietf-hpke-pq-04.
   no rsa/ecc/x25519/ed25519/p-curves in default path.
2. no custom crypto. only hpke 0.15.2, default-features=false, features=["mlkem","aes"].
3. no legacy fallback. hybrid/classical only behind an explicit non-default feature + spec update.
4. aead only. no raw block modes, no md5/sha1/des/rc4.
5. spec.md is the wire-format source. update spec + kat + changelog together.
6. strict parsing, typed errors, no panic on untrusted input; constant-time from deps only.
7. zeroize secrets; #![forbid(unsafe_code)].
8. honest threat model: confidentiality + integrity + pq kem. no anonymity claim; metadata not hidden.
9. git: commit locally, then push to the user's own remote (origin). no force-push,
   no history rewrite. crates.io publish is separate and stays.
10. security.md: responsible disclosure.
11. no app assumptions: no chat/session/user concepts, no i/o, no runtime, no global state.
    rng and buffers are caller-provided.
12. integration first: minimal deps, additive features, no_std-ready api from day 1;
    std/alloc/getrandom optional.

## tooling
- msrv 1.100, edition 2024, MIT OR Apache-2.0.
- dependencies stay at latest compatible versions; review and rerun kat on bumps.
- fmt, clippy -D warnings, test --all-features, check --no-default-features,
  cargo deny/audit, publish --dry-run.
- review hpke updates; rerun kat.
- run `python3 tools/pqc_scan.py . --fail-on high` before release; keep it at zero findings.

## refs
- anthropic/openai joint statement (2026-12-05)
- cisa/oncd/nsa statement (2026-12-02)
- nist fips 203/204, rfc 9180, draft-ietf-hpke-pq-04, hpke 0.15.2 docs
