#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{Envelope, Error, HEADER_LEN, KeyPair, TAG_LEN, open, open_inout};

const IKM: [u8; 64] = [0x51; 64];
const HYBRID_SEED: [u8; 32] = [0x52; 32];

// open can only fail with these documented variants when the keys are valid
fn documented(err: Error) -> bool {
    matches!(
        err,
        Error::BadVersion | Error::BadSuite | Error::BadLength | Error::BadKey | Error::Crypto
    )
}

fn enc_len(suite: u8) -> usize {
    match suite {
        wcp_core::SUITE => wcp_core::ENC_LEN,
        wcp_core::hybrid::SUITE => wcp_core::hybrid::ENC_LEN,
        other => panic!("unexpected suite {other}"),
    }
}

fn check(
    env: &Envelope<'_>,
    info: &[u8],
    aad: &[u8],
    base_sk: &wcp_core::PrivateKey,
    hybrid_sk: &wcp_core::hybrid::PrivateKey,
) {
    assert_eq!(env.version(), wcp_core::VERSION);
    assert!(env.ct().len() >= TAG_LEN);
    assert_eq!(env.enc().len(), enc_len(env.suite()));

    let meta = env.metadata();
    assert_eq!(meta.enc_len, env.enc().len());
    assert_eq!(meta.ct_len, env.ct().len());
    assert_eq!(meta.overhead + meta.payload_len, meta.total);

    // a successful parse must round-trip exactly
    assert_eq!(Envelope::parse(&env.encode()).unwrap(), *env);

    // a key from the other suite is rejected before any crypto
    match env.suite() {
        wcp_core::SUITE => assert_eq!(
            wcp_core::hybrid::open(info, hybrid_sk, &env.encode(), aad),
            Err(Error::BadSuite)
        ),
        wcp_core::hybrid::SUITE => assert_eq!(
            open(info, base_sk, &env.encode(), aad),
            Err(Error::BadSuite)
        ),
        _ => unreachable!(),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }

    // split into info / aad / envelope
    let info_len = data[0] as usize % data.len();
    let (info, rest) = data.split_at(info_len);
    let aad_len = (data[1] as usize % rest.len().max(1)).min(rest.len());
    let (aad, env) = rest.split_at(aad_len);

    let kp = KeyPair::from_ikm(&IKM).expect("fixed ikm must derive a key pair");
    let hsk = wcp_core::hybrid::PrivateKey::from_seed(&HYBRID_SEED)
        .expect("fixed hybrid seed must parse");

    if let Ok(parsed) = Envelope::parse(env) {
        assert_eq!(parsed.metadata().total, env.len());
        check(&parsed, info, aad, kp.private(), &hsk);
    }

    let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
    let mut out = vec![0u8; 4096];
    if let Err(err) = open_inout(info, kp.private(), env, aad, &mut aad_buf, &mut out) {
        assert!(documented(err), "undocumented open_inout error: {err:?}");
    }
    if let Err(err) = open(info, kp.private(), env, aad) {
        assert!(documented(err), "undocumented open error: {err:?}");
    }

    // occasionally force the suite byte to 2 to reach the hybrid branch
    if data[0] & 1 == 0 && env.len() >= HEADER_LEN {
        let mut forced = env.to_vec();
        forced[1] = wcp_core::hybrid::SUITE;
        let min = HEADER_LEN + wcp_core::hybrid::ENC_LEN + TAG_LEN;
        if forced.len() < min {
            forced.resize(min, 0);
        }

        if let Ok(parsed) = Envelope::parse(&forced) {
            assert_eq!(parsed.metadata().total, forced.len());
            check(&parsed, info, aad, kp.private(), &hsk);
        }

        let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
        let mut out = vec![0u8; 4096];
        if let Err(err) = open_inout(info, kp.private(), &forced, aad, &mut aad_buf, &mut out) {
            assert!(documented(err), "undocumented open_inout error: {err:?}");
        }
        if let Err(err) = open(info, kp.private(), &forced, aad) {
            assert!(documented(err), "undocumented open error: {err:?}");
        }
        if let Err(err) = wcp_core::hybrid::open(info, &hsk, &forced, aad) {
            assert!(documented(err), "undocumented hybrid open error: {err:?}");
        }
    }
});
