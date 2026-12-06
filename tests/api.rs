use wcp_core::{Error, KeyPair, PrivateKey, PublicKey, SUITE, VERSION, info, open, seal};

#[test]
fn roundtrip() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"ctx");
    let env = seal(&inf, kp.public(), b"secret", b"aad").unwrap();
    assert_eq!(env[0], VERSION);
    assert_eq!(env[1], SUITE);
    assert_eq!(open(&inf, kp.private(), &env, b"aad").unwrap(), b"secret");
}

#[test]
fn wrong_key() {
    let a = KeyPair::generate();
    let b = KeyPair::generate();
    let inf = info(b"app", b"ctx");
    let env = seal(&inf, a.public(), b"secret", b"").unwrap();
    assert_eq!(open(&inf, b.private(), &env, b""), Err(Error::Crypto));
}

#[test]
fn tampered_ct() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"ctx");
    let mut env = seal(&inf, kp.public(), b"secret", b"aad").unwrap();
    let last = env.len() - 1;
    env[last] ^= 1;
    assert_eq!(open(&inf, kp.private(), &env, b"aad"), Err(Error::Crypto));
}

#[test]
fn bad_header() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"ctx");
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();

    let mut v = env.clone();
    v[0] = 2;
    assert_eq!(open(&inf, kp.private(), &v, b""), Err(Error::BadVersion));

    let mut v = env.clone();
    v[1] = 2;
    assert_eq!(open(&inf, kp.private(), &v, b""), Err(Error::BadSuite));

    assert_eq!(
        open(&inf, kp.private(), &env[..10], b""),
        Err(Error::BadLength)
    );
}

#[test]
fn wrong_info_or_aad() {
    let kp = KeyPair::generate();
    let env = seal(&info(b"app", b"ctx"), kp.public(), b"secret", b"aad").unwrap();
    assert_eq!(
        open(&info(b"app", b"other"), kp.private(), &env, b"aad"),
        Err(Error::Crypto)
    );
    assert_eq!(
        open(&info(b"app", b"ctx"), kp.private(), &env, b"other"),
        Err(Error::Crypto)
    );
}

#[test]
fn deterministic_keys() {
    let a = KeyPair::from_ikm(&[7; 32]);
    let b = KeyPair::from_ikm(&[7; 32]);
    assert_eq!(a.public(), b.public());
    assert_eq!(a.private().as_bytes(), b.private().as_bytes());
}

#[test]
fn bad_key_length() {
    assert_eq!(PublicKey::from_bytes(&[0; 10]), Err(Error::BadLength));
    assert!(matches!(
        PrivateKey::from_seed(&[0; 10]),
        Err(Error::BadLength)
    ));
}
