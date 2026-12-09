// shared helpers for the integration tests.

pub mod fixture;
pub mod rng;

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
