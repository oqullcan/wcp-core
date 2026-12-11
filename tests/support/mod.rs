// shared helpers for the integration tests.

pub mod fixture;
pub mod rng;

/// build an exact-size buffer: `bytes` at the front, zero padding to `len`.
#[allow(dead_code)]
pub fn padded(bytes: &[u8], len: usize) -> Vec<u8> {
    assert!(
        bytes.len() <= len,
        "padded: {} bytes do not fit in {len}",
        bytes.len()
    );
    let mut out = vec![0u8; len];
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

/// suite-1 key pair from a committed private seed.
#[allow(dead_code)]
pub fn keypair_from(seed: &[u8]) -> wcp_core::KeyPair {
    wcp_core::KeyPair::from_seed(seed).expect("valid key seed")
}

/// find a `key=value` line and hex-decode its value.
///
/// splits on the first `=` and compares the whole key, so `sk` never matches `skRm`.
/// panics on a duplicate key, so an ambiguous vector cannot pass silently.
pub fn field(data: &str, key: &str) -> Vec<u8> {
    let mut found: Option<&str> = None;
    for line in data.lines() {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        if name != key {
            continue;
        }
        assert!(found.is_none(), "duplicate field {key}");
        found = Some(value);
    }
    let value = found.unwrap_or_else(|| panic!("missing field {key}"));
    hex::decode(value).unwrap_or_else(|e| panic!("field {key} is not hex: {e}"))
}
