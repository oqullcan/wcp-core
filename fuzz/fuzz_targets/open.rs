#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{KeyPair, PrivateKey, PublicKey, open_inout};

const SK: [u8; 64] = [0x5a; 64];

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }

    // first byte picks the info length, the rest is the envelope
    let info_len = (data[0] as usize) % (data.len() - 1);
    let info = &data[1..1 + info_len];
    let env = &data[1 + info_len..];
    let aad = &data[..1];

    let _ = PublicKey::from_bytes(data);
    let _ = PrivateKey::from_seed(data);

    if let Ok(sk) = PrivateKey::from_seed(&SK) {
        let mut aad_buf = [0u8; 2];
        let mut out = [0u8; 4096];
        let _ = open_inout(info, &sk, env, aad, &mut aad_buf, &mut out);

        let _ = wcp_core::hybrid::open(info, &{
            // arbitrary 32-byte seed for the hybrid key
            let mut seed = [0u8; 32];
            for (i, b) in seed.iter_mut().enumerate() {
                *b = data.get(i).copied().unwrap_or(0);
            }
            wcp_core::hybrid::PrivateKey::from_seed(&seed).unwrap()
        }, env, aad);
    }

    let _ = KeyPair::from_ikm(data);
});
