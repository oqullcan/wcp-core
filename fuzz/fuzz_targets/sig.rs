#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::sig::{KeyPair, SIG_LEN, VERIFY_LEN, verify};

fuzz_target!(|data: &[u8]| {
    // arbitrary slices: length checks and error paths
    let _ = verify(data, data, data);

    if data.is_empty() {
        return;
    }

    // exact-length buffers filled from arbitrary bytes so the ml-dsa
    // decode and verify paths run for every input
    let mut public = vec![0u8; VERIFY_LEN];
    let mut signature = vec![0u8; SIG_LEN];
    for (i, b) in public.iter_mut().enumerate() {
        *b = data[i % data.len()];
    }
    for (i, b) in signature.iter_mut().enumerate() {
        *b = data[(i + 1) % data.len()];
    }
    let _ = verify(&public, data, &signature);

    // sign -> verify roundtrip with a fixed key
    if let Ok(keys) = KeyPair::from_seed(&[0x42; 32]) {
        let vk = keys.verifying_key();
        let sig = keys.sign(data).expect("signing must succeed");
        verify(&vk, data, &sig).expect("a fresh signature must verify");
    }
});
