#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{KeyPair, PrivateKey, PublicKey};

fuzz_target!(|data: &[u8]| {
    // every parser must reject arbitrary input without panicking
    let _ = PublicKey::from_bytes(data);
    let _ = PrivateKey::from_seed(data);
    let _ = KeyPair::from_seed(data);
    let _ = KeyPair::from_ikm(data);
});
