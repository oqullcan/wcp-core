#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{Envelope, HEADER_LEN, KeyPair, TAG_LEN, open, open_inout};

const IKM: [u8; 64] = [0x51; 64];
const HYBRID_SEED: [u8; 32] = [0x52; 32];

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }

    // split into info / aad / envelope
    let info_len = data[0] as usize % data.len();
    let (info, rest) = data.split_at(info_len);
    let aad_len = (data[1] as usize % rest.len().max(1)).min(rest.len());
    let (aad, env) = rest.split_at(aad_len);

    // accessors on the raw envelope
    if let Ok(parsed) = Envelope::parse(env) {
        let _ = parsed.version();
        let _ = parsed.suite();
        let _ = parsed.enc().len();
        let _ = parsed.ct().len();
        let _ = parsed.encode();

        let meta = parsed.metadata();
        assert_eq!(meta.total, env.len());
        assert_eq!(meta.enc_len, parsed.enc().len());
        assert_eq!(meta.ct_len, parsed.ct().len());
        assert_eq!(meta.overhead + meta.payload_len, meta.total);

        // a successful parse must round-trip exactly
        assert_eq!(parsed.encode(), env);
        assert_eq!(Envelope::parse(&parsed.encode()).unwrap(), parsed);
    }

    let Ok(kp) = KeyPair::from_ikm(&IKM) else {
        return;
    };

    let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
    let mut out = vec![0u8; 4096];
    let _ = open_inout(info, kp.private(), env, aad, &mut aad_buf, &mut out);
    let _ = open(info, kp.private(), env, aad);

    // occasionally force the suite byte to 2 to reach the hybrid branch
    if data[0] & 1 == 0 && env.len() >= HEADER_LEN {
        let mut forced = env.to_vec();
        forced[1] = wcp_core::hybrid::SUITE;
        let min = HEADER_LEN + wcp_core::hybrid::ENC_LEN + TAG_LEN;
        if forced.len() < min {
            forced.resize(min, 0);
        }

        if let Ok(parsed) = Envelope::parse(&forced) {
            let _ = parsed.suite();
            let _ = parsed.enc().len();
            let _ = parsed.ct().len();
            let _ = parsed.metadata();

            assert_eq!(parsed.encode(), forced);
            assert_eq!(Envelope::parse(&parsed.encode()).unwrap(), parsed);
        }

        let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
        let mut out = vec![0u8; 4096];
        let _ = open_inout(info, kp.private(), &forced, aad, &mut aad_buf, &mut out);
        let _ = open(info, kp.private(), &forced, aad);

        if let Ok(hsk) = wcp_core::hybrid::PrivateKey::from_seed(&HYBRID_SEED) {
            let _ = wcp_core::hybrid::open(info, &hsk, &forced, aad);
        }
    }
});
