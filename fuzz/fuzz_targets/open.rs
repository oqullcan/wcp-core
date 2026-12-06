#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{KeyPair, PrivateKey, open_inout};

const SK: [u8; 64] = [0x5a; 64];

fuzz_target!(|data: &[u8]| {
    let sk = match PrivateKey::from_seed(&SK) {
        Ok(sk) => sk,
        Err(_) => return,
    };
    let info = [0u8; 2];
    let mut aad_buf = [0u8; 2];
    let mut out = [0u8; 4096];
    let _ = open_inout(&info, &sk, data, b"", &mut aad_buf, &mut out);

    let _ = KeyPair::from_ikm(data);
});
