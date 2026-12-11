#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{Envelope, Error, PrivateKey, Psk, open, open_capped, open_psk, open_psk_capped};

const SK: [u8; 64] = [0x5a; 64];
const PSK_KEY: [u8; 32] = [0x33; 32];
const PSK_ID: &[u8] = b"id";

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }

    // first byte picks the info length, the rest is the envelope
    let info_len = (data[0] as usize) % (data.len() - 1);
    let info = &data[1..1 + info_len];
    let env = &data[1 + info_len..];
    let aad = &data[..1];
    let byte = data[0] as usize;

    let sk = PrivateKey::from_seed(&SK).expect("fixed test key must parse");
    let psk = Psk::new(&PSK_KEY, PSK_ID).expect("fixed psk must parse");

    let uncapped = open(info, &sk, env, aad);
    let uncapped_psk = open_psk(info, &sk, &psk, env, aad);

    match Envelope::parse(env) {
        Ok(parsed) => {
            let payload = parsed.metadata().payload_len;
            // 0, one below, exactly at and one above the implied length,
            // plus an arbitrary cap from the input
            for max in [
                0,
                payload.saturating_sub(1),
                payload,
                payload.saturating_add(1),
                byte,
            ] {
                let got = open_capped(info, &sk, env, aad, max);
                let got_psk = open_psk_capped(info, &sk, &psk, env, aad, max);
                if max < payload {
                    assert_eq!(
                        got,
                        Err(Error::TooLarge),
                        "cap {max} below payload {payload}"
                    );
                    assert_eq!(
                        got_psk,
                        Err(Error::TooLarge),
                        "psk cap {max} below payload {payload}"
                    );
                } else {
                    // within the cap the capped path must match open exactly
                    assert_eq!(got, uncapped, "cap {max} at or above payload {payload}");
                    assert_eq!(
                        got_psk, uncapped_psk,
                        "psk cap {max} at or above payload {payload}"
                    );
                }
            }
        }
        Err(Error::BadVersion | Error::BadSuite | Error::BadLength) => {
            // a malformed envelope fails at parse before the cap is checked
            for max in [0, byte, usize::MAX] {
                assert_eq!(open_capped(info, &sk, env, aad, max), uncapped);
                assert_eq!(
                    open_psk_capped(info, &sk, &psk, env, aad, max),
                    uncapped_psk
                );
            }
        }
        Err(other) => panic!("undocumented parse error: {other:?}"),
    }
});
