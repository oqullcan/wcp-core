#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{Envelope, KeyPair, PrivateKey, PublicKey, TAG_LEN, open_inout};

const SK: [u8; 64] = [0x5a; 64];
const IKM: [u8; 64] = [0x51; 64];

// 0xaa marks bytes the library never wrote
const SENTINEL: u8 = 0xaa;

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
        let mut out = [SENTINEL; 4096];
        let res = open_inout(info, &sk, env, aad, &mut aad_buf, &mut out);

        // on error the buffer is either untouched (early error, e.g. bad key
        // setup) or fully zeroed (aead failure). anything else means a partial
        // plaintext was left behind.
        if let (Err(e), Ok(parsed)) = (&res, Envelope::parse(env)) {
            if e.is_authentication() {
                let body = parsed.ct().len() - TAG_LEN;
                if body <= out.len() {
                    let zeroed = out[..body].iter().all(|&b| b == 0);
                    let untouched = out[..body].iter().all(|&b| b == SENTINEL);
                    assert!(zeroed || untouched, "partial plaintext left in out");
                }
            }
        }

        let _ = wcp_core::hybrid::open(info, &{
            // arbitrary 32-byte seed for the hybrid key
            let mut seed = [0u8; 32];
            for (i, b) in seed.iter_mut().enumerate() {
                *b = data.get(i).copied().unwrap_or(0);
            }
            wcp_core::hybrid::PrivateKey::from_seed(&seed).unwrap()
        }, env, aad);

        // deterministic tamper case: a valid envelope with a flipped tag
        // reaches the aead, so the buffer must be zeroed exactly.
        if let Ok(kp) = KeyPair::from_ikm(&IKM) {
            if let Ok(ctx) = wcp_core::info(b"fuzz", b"") {
                if let Ok(mut sealed) = wcp_core::seal(&ctx, kp.public(), b"x", aad) {
                    if let Some(last) = sealed.last_mut() {
                        *last ^= 0xff;
                    }
                    if let Ok(parsed) = Envelope::parse(&sealed) {
                        let body = parsed.ct().len() - TAG_LEN;
                        let mut aad_buf = vec![0u8; wcp_core::HEADER_LEN + aad.len()];
                        let mut out = [SENTINEL; 4096];
                        let r = open_inout(
                            &ctx, kp.private(), &sealed, aad, &mut aad_buf, &mut out,
                        );
                        assert!(matches!(r, Err(ref e) if e.is_authentication()));
                        assert!(
                            out[..body].iter().all(|&b| b == 0),
                            "aead failure must zero the output buffer"
                        );
                    }
                }
            }
        }
    }

    let _ = KeyPair::from_ikm(data);
});
