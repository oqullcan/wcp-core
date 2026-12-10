#![cfg(feature = "std")]

use wcp_core::{
    ENC_LEN, Envelope, Error, HEADER_LEN, KeyPair, PrivateKey, PublicKey, SUITE, VERSION, export,
    info, info_into, open, open_inout, seal,
};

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
    let a = KeyPair::generate();
    let b = KeyPair::generate();
    let inf = info(b"app", b"ctx").unwrap();
    let env = seal(&inf, a.public(), b"secret", b"").unwrap();
    assert_eq!(open(&inf, b.private(), &env, b""), Err(Error::Crypto));
}

#[test]
fn tampered_ct() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"ctx").unwrap();
    let mut env = seal(&inf, kp.public(), b"secret", b"aad").unwrap();
    let last = env.len() - 1;
    env[last] ^= 1;
    assert_eq!(open(&inf, kp.private(), &env, b"aad"), Err(Error::Crypto));
}

#[test]
fn bad_header() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"ctx").unwrap();
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();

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
    let kp = KeyPair::generate();
    let env = seal(
        &info(b"app", b"ctx").unwrap(),
        kp.public(),
        b"secret",
        b"aad",
    )
    .unwrap();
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
    assert!(matches!(KeyPair::from_ikm(&[]), Err(Error::BadLength)));
    assert!(matches!(KeyPair::from_ikm(&[1]), Err(Error::BadLength)));
    assert!(matches!(KeyPair::from_ikm(&[1; 31]), Err(Error::BadLength)));
    assert!(KeyPair::from_ikm(&[1; 32]).is_ok());
    assert!(KeyPair::from_ikm(&[1; 64]).is_ok());
    assert!(KeyPair::from_ikm(&[1; 4096]).is_ok());
}

#[test]
fn bad_key_length() {
    assert_eq!(PublicKey::from_bytes(&[0; 10]), Err(Error::BadLength));
    assert!(matches!(
        PrivateKey::from_seed(&[0; 10]),
        Err(Error::BadLength)
    ));
    assert!(matches!(
        KeyPair::from_seed(&[0; 10]),
        Err(Error::BadLength)
    ));
    assert_eq!(PublicKey::from_bytes(&[0xff; 1184]), Err(Error::BadKey));
}

#[test]
fn bad_enc() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"ctx").unwrap();
    let mut env = seal(&inf, kp.public(), b"secret", b"").unwrap();
    for b in &mut env[HEADER_LEN..HEADER_LEN + ENC_LEN] {
        *b = 0xff;
    }
    assert_eq!(open(&inf, kp.private(), &env, b""), Err(Error::Crypto));
}

#[cfg(not(feature = "hybrid"))]
#[test]
fn suite2_rejected_without_feature() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"ctx").unwrap();
    let mut bytes = vec![VERSION, 2];
    bytes.extend_from_slice(&[0u8; 1120 + 16]);
    assert_eq!(open(&inf, kp.private(), &bytes, b""), Err(Error::BadSuite));
}

#[test]
fn oversized_inputs() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"ctx").unwrap();
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();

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
    let kp = KeyPair::generate();
    let prefix = b"app";
    // the info string is u16 length-prefixed, so exactly u16::MAX bytes is the cap.
    let context = vec![0u8; u16::MAX as usize - 2 - prefix.len()];
    let inf = info(prefix, &context).unwrap();
    assert_eq!(inf.len(), u16::MAX as usize);

    let env = seal(&inf, kp.public(), b"secret", b"aad").unwrap();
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
    let env = seal(&inf, kp.public(), pt, b"aad").unwrap();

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
    // canary: relies on the aead checking the tag before decrypting
    let kp = KeyPair::from_ikm(&[3; 32]).unwrap();
    let inf = info(b"app", b"buffer").unwrap();
    let pt = b"top secret plaintext";
    let env = seal(&inf, kp.public(), pt, b"").unwrap();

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
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();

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
    let kp = KeyPair::generate();
    let inf = info(b"app", b"suite").unwrap();
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();
    let parsed = Envelope::parse(&env).unwrap();
    assert_eq!(parsed.suite(), SUITE);
    assert!(!parsed.is_hybrid());
}

#[cfg(feature = "hybrid-inout")]
#[test]
fn suite_accessor_hybrid() {
    let kp = wcp_core::hybrid::KeyPair::generate();
    let inf = info(b"app", b"suite").unwrap();
    let env = wcp_core::hybrid::seal(&inf, kp.public(), b"secret", b"").unwrap();
    let parsed = Envelope::parse(&env).unwrap();
    assert_eq!(parsed.suite(), wcp_core::hybrid::SUITE);
    assert!(parsed.is_hybrid());

    // a default-suite envelope in the same build is still not hybrid.
    let kp = KeyPair::generate();
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();
    assert!(!Envelope::parse(&env).unwrap().is_hybrid());
}
