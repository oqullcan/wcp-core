#![cfg(feature = "std")]

#[path = "support/rng.rs"]
mod rng;

use rng::Fixed;
use wcp_core::{
    ENC_LEN, Envelope, Error, HEADER_LEN, KeyPair, PrivateKey, PublicKey, SUITE, SuiteKind,
    VERSION, export, info, info_into, open, open_inout, seal, seal_with_rng,
};

// deterministic envelope so a failing assertion is reproducible.
fn sealed(info: &[u8], keys: &KeyPair, pt: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut rng = Fixed::new(vec![0x5a; 32]);
    seal_with_rng(info, keys.public(), pt, aad, &mut rng).unwrap()
}

#[test]
fn roundtrip() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"ctx").unwrap();
    let env = seal(&inf, kp.public(), b"secret", b"aad").unwrap();
    assert_eq!(env[0], VERSION);
    assert_eq!(env[1], SUITE);
    assert_eq!(open(&inf, kp.private(), &env, b"aad").unwrap(), b"secret");
}

#[test]
fn wrong_key() {
    let a = KeyPair::from_ikm(&[1; 32]).unwrap();
    let b = KeyPair::from_ikm(&[2; 32]).unwrap();
    let inf = info(b"app", b"ctx").unwrap();
    let env = sealed(&inf, &a, b"secret", b"");
    assert_eq!(open(&inf, b.private(), &env, b""), Err(Error::Crypto));
}

#[test]
fn tampered_ct() {
    let kp = KeyPair::from_ikm(&[3; 32]).unwrap();
    let inf = info(b"app", b"ctx").unwrap();
    let mut env = sealed(&inf, &kp, b"secret", b"aad");
    let last = env.len() - 1;
    env[last] ^= 1;
    assert_eq!(open(&inf, kp.private(), &env, b"aad"), Err(Error::Crypto));
}

#[test]
fn bad_header() {
    let kp = KeyPair::from_ikm(&[4; 32]).unwrap();
    let inf = info(b"app", b"ctx").unwrap();
    let env = sealed(&inf, &kp, b"secret", b"");

    let mut v = env.clone();
    v[0] = 2;
    assert_eq!(open(&inf, kp.private(), &v, b""), Err(Error::BadVersion));

    let mut v = env.clone();
    v[1] = 3;
    assert_eq!(open(&inf, kp.private(), &v, b""), Err(Error::BadSuite));

    assert_eq!(
        open(&inf, kp.private(), &env[..10], b""),
        Err(Error::BadLength)
    );
}

#[test]
fn wrong_info_or_aad() {
    let kp = KeyPair::from_ikm(&[5; 32]).unwrap();
    let env = sealed(&info(b"app", b"ctx").unwrap(), &kp, b"secret", b"aad");
    assert_eq!(
        open(&info(b"app", b"other").unwrap(), kp.private(), &env, b"aad"),
        Err(Error::Crypto)
    );
    assert_eq!(
        open(&info(b"app", b"ctx").unwrap(), kp.private(), &env, b"other"),
        Err(Error::Crypto)
    );
}

#[test]
fn deterministic_keys() {
    let a = KeyPair::from_ikm(&[7; 32]).unwrap();
    let b = KeyPair::from_ikm(&[7; 32]).unwrap();
    assert_eq!(a.public(), b.public());
    assert_eq!(a.private().as_seed(), b.private().as_seed());
}

#[test]
fn ikm_min_length() {
    assert_eq!(KeyPair::from_ikm(&[]).err(), Some(Error::BadLength));
    assert_eq!(KeyPair::from_ikm(&[1]).err(), Some(Error::BadLength));
    assert_eq!(KeyPair::from_ikm(&[1; 31]).err(), Some(Error::BadLength));
    assert!(KeyPair::from_ikm(&[1; 32]).is_ok());
    assert!(KeyPair::from_ikm(&[1; 64]).is_ok());
    assert!(KeyPair::from_ikm(&[1; 4096]).is_ok());
}

#[test]
fn bad_key_length() {
    assert_eq!(PublicKey::from_bytes(&[0; 10]), Err(Error::BadLength));
    assert_eq!(
        PrivateKey::from_seed(&[0; 10]).err(),
        Some(Error::BadLength)
    );
    assert_eq!(KeyPair::from_seed(&[0; 10]).err(), Some(Error::BadLength));
    assert_eq!(PublicKey::from_bytes(&[0xff; 1184]), Err(Error::BadKey));
}

#[test]
fn bad_enc() {
    let kp = KeyPair::from_ikm(&[6; 32]).unwrap();
    let inf = info(b"app", b"ctx").unwrap();
    let mut env = sealed(&inf, &kp, b"secret", b"");
    for b in &mut env[HEADER_LEN..HEADER_LEN + ENC_LEN] {
        *b = 0xff;
    }
    assert_eq!(open(&inf, kp.private(), &env, b""), Err(Error::Crypto));
}

#[cfg(not(feature = "hybrid"))]
#[test]
fn suite2_rejected_without_feature() {
    let kp = KeyPair::from_ikm(&[7; 32]).unwrap();
    let inf = info(b"app", b"ctx").unwrap();
    let mut bytes = vec![VERSION, 2];
    bytes.extend_from_slice(&[0u8; 1120 + 16]);
    assert_eq!(open(&inf, kp.private(), &bytes, b""), Err(Error::BadSuite));
}

#[test]
fn oversized_inputs() {
    let kp = KeyPair::from_ikm(&[8; 32]).unwrap();
    let inf = info(b"app", b"ctx").unwrap();
    let env = sealed(&inf, &kp, b"secret", b"");

    let mut big = env.clone();
    big.extend_from_slice(&[0u8; 1 << 16]);
    assert_eq!(open(&inf, kp.private(), &big, b""), Err(Error::Crypto));

    let mut huge = vec![0u8; 1 << 20];
    huge[..env.len()].copy_from_slice(&env);
    assert_eq!(open(&inf, kp.private(), &huge, b""), Err(Error::Crypto));

    let long_prefix = vec![0u8; u16::MAX as usize + 1];
    let mut buf = vec![0u8; long_prefix.len() + 2];
    assert_eq!(
        info_into(&mut buf, &long_prefix, b""),
        Err(Error::BadLength)
    );
    assert_eq!(info(&long_prefix, b""), Err(Error::BadLength));
    assert_eq!(info(b"a", &long_prefix), Err(Error::BadLength));

    let long_info = vec![0u8; u16::MAX as usize + 1];
    assert_eq!(
        open(&long_info, kp.private(), &env, b""),
        Err(Error::BadLength)
    );
    assert_eq!(
        export(&long_info, kp.private(), &env, b"ctx", &mut [0u8; 32]),
        Err(Error::BadLength)
    );
}

#[test]
fn info_at_u16_max_roundtrips() {
    let kp = KeyPair::from_ikm(&[9; 32]).unwrap();
    let prefix = b"app";
    // the info string is u16 length-prefixed, so exactly u16::MAX bytes is the cap.
    let context = vec![0u8; u16::MAX as usize - 2 - prefix.len()];
    let inf = info(prefix, &context).unwrap();
    assert_eq!(inf.len(), u16::MAX as usize);

    let env = sealed(&inf, &kp, b"secret", b"aad");
    assert_eq!(open(&inf, kp.private(), &env, b"aad").unwrap(), b"secret");

    // one byte past the cap is rejected.
    let context = vec![0u8; u16::MAX as usize + 1 - 2 - prefix.len()];
    assert_eq!(info(prefix, &context), Err(Error::BadLength));
}

#[test]
fn concurrent_open_and_export() {
    let kp = KeyPair::from_ikm(&[5; 32]).unwrap();
    let inf = info(b"app", b"concurrent").unwrap();
    let pt = b"shared plaintext";
    let env = sealed(&inf, &kp, pt, b"aad");

    let mut expected = [0u8; 32];
    export(&inf, kp.private(), &env, b"ctx", &mut expected).unwrap();

    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(s.spawn(|| {
                let opened = open(&inf, kp.private(), &env, b"aad").unwrap();
                let mut secret = [0u8; 32];
                export(&inf, kp.private(), &env, b"ctx", &mut secret).unwrap();
                (opened, secret)
            }));
        }
        for h in handles {
            let (opened, secret) = h.join().unwrap();
            assert_eq!(opened, pt);
            assert_eq!(secret, expected);
        }
    });
}

#[test]
fn failed_open_leaves_no_plaintext() {
    // open_inout zeroizes `out` on any failure, so a failed open can never
    // leave plaintext in the caller's buffer.
    let kp = KeyPair::from_ikm(&[3; 32]).unwrap();
    let inf = info(b"app", b"buffer").unwrap();
    let pt = b"top secret plaintext";
    let env = sealed(&inf, &kp, pt, b"");

    let mut bad = env.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;

    assert_eq!(open(&inf, kp.private(), &bad, b""), Err(Error::Crypto));

    let mut out = [0xaa; 20];
    let mut aad_buf = [0u8; 2];
    assert_eq!(
        open_inout(&inf, kp.private(), &bad, b"", &mut aad_buf, &mut out),
        Err(Error::Crypto)
    );
    assert_eq!(out, [0u8; 20]);
}

#[test]
fn export_is_deterministic() {
    let kp = KeyPair::from_ikm(&[3; 32]).unwrap();
    let inf = info(b"app", b"export").unwrap();
    let env = sealed(&inf, &kp, b"secret", b"");

    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    export(&inf, kp.private(), &env, b"ctx", &mut a).unwrap();
    export(&inf, kp.private(), &env, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);

    let mut c = [0u8; 32];
    export(&inf, kp.private(), &env, b"other", &mut c).unwrap();
    assert_ne!(a, c);

    // export does not authenticate the ciphertext, so a wrong key succeeds
    // with a different secret instead of returning an error.
    let other = KeyPair::from_ikm(&[4; 32]).unwrap();
    export(&inf, other.private(), &env, b"ctx", &mut c).unwrap();
    assert_ne!(a, c);

    // export ignores the ciphertext, so a tampered envelope still exports
    let mut bad = env.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let mut d = [0u8; 32];
    export(&inf, kp.private(), &bad, b"ctx", &mut d).unwrap();
    assert_eq!(a, d);
}

#[test]
fn suite_accessor_default() {
    let kp = KeyPair::from_ikm(&[10; 32]).unwrap();
    let inf = info(b"app", b"suite").unwrap();
    let env = sealed(&inf, &kp, b"secret", b"");
    let parsed = Envelope::parse(&env).unwrap();
    assert_eq!(parsed.suite(), SUITE);
    assert!(!parsed.is_hybrid());
}

#[test]
fn suite_kind_mapping() {
    assert_eq!(SuiteKind::from_id(SUITE), SuiteKind::MlKem768);
    assert_eq!(SuiteKind::MlKem768.id(), SUITE);
    assert_eq!(SuiteKind::MlKem768.name(), "mlkem768");

    assert_eq!(SuiteKind::from_id(2), SuiteKind::XWing);
    assert_eq!(SuiteKind::XWing.id(), 2);
    assert_eq!(SuiteKind::XWing.name(), "xwing");

    // unknown ids are preserved. an unknown suite cannot arrive via
    // Envelope::parse (bad suite) nor Metadata construction (non-exhaustive),
    // so from_id is the reachable path for this mapping.
    for id in [0u8, 3, 99, 0xff] {
        assert_eq!(SuiteKind::from_id(id), SuiteKind::Unknown(id));
        assert_eq!(SuiteKind::Unknown(id).id(), id);
        assert_eq!(SuiteKind::Unknown(id).name(), "unknown");
    }
}

#[test]
fn suite_kind_accessors_default() {
    let kp = KeyPair::from_ikm(&[10; 32]).unwrap();
    let inf = info(b"app", b"suite").unwrap();
    let env = sealed(&inf, &kp, b"secret", b"");
    let parsed = Envelope::parse(&env).unwrap();
    assert_eq!(parsed.suite_kind(), SuiteKind::MlKem768);
    assert_eq!(parsed.suite_kind().id(), parsed.suite());

    let meta = parsed.metadata();
    assert_eq!(meta.suite_kind(), SuiteKind::MlKem768);
    assert_eq!(meta.suite_name(), meta.suite_kind().name());
    assert_eq!(meta.suite_name(), "mlkem768");
}

#[cfg(feature = "hybrid-inout")]
#[test]
fn suite_accessor_hybrid() {
    let kp = wcp_core::hybrid::KeyPair::from_ikm(&[11; 32]).unwrap();
    let inf = info(b"app", b"suite").unwrap();
    let mut rng = Fixed::new(vec![0x5b; 32]);
    let env = wcp_core::hybrid::seal_with_rng(&inf, kp.public(), b"secret", b"", &mut rng).unwrap();
    let parsed = Envelope::parse(&env).unwrap();
    assert_eq!(parsed.suite(), wcp_core::hybrid::SUITE);
    assert!(parsed.is_hybrid());
    assert_eq!(parsed.suite_kind(), SuiteKind::XWing);
    assert_eq!(parsed.suite_kind().name(), "xwing");
    let meta = parsed.metadata();
    assert_eq!(meta.suite_kind(), SuiteKind::XWing);
    assert_eq!(meta.suite_name(), "xwing");

    // a default-suite envelope in the same build is still not hybrid.
    let kp = KeyPair::from_ikm(&[12; 32]).unwrap();
    let env = sealed(&inf, &kp, b"secret", b"");
    assert!(!Envelope::parse(&env).unwrap().is_hybrid());
}
