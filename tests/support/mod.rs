// shared helpers for the integration tests.

pub mod fixture;
pub mod rng;

/// find a `key=value` line and hex-decode its value.
///
/// splits on the first `=` and compares the whole key, so `sk` never matches `skRm`.
pub fn field(data: &str, key: &str) -> Vec<u8> {
    let value = data
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name == key).then_some(value)
        })
        .unwrap_or_else(|| panic!("missing field {key}"));
    hex::decode(value).unwrap()
}
