#![cfg(feature = "std")]

use wcp_core::{Error, KeyPair, Psk, info, open, open_psk, seal, seal_psk};

const KEY: [u8; 32] = [9; 32];

#[test]
fn psk_roundtrip() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk::new(&KEY, b"device-1").unwrap();

    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"aad").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &psk, &env, b"aad").unwrap(),
        b"secret"
    );
}

#[test]
fn wrong_psk_or_id_fails() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk::new(&KEY, b"device-1").unwrap();
    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let wrong_key = Psk::new(&[8; 32], b"device-1").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &wrong_key, &env, b""),
        Err(Error::Crypto)
    );

    let wrong_id = Psk::new(&KEY, b"device-2").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &wrong_id, &env, b""),
        Err(Error::Crypto)
    );
}

#[test]
fn modes_do_not_mix() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk::new(&KEY, b"device-1").unwrap();

    let psk_env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();
    assert_eq!(open(&inf, kp.private(), &psk_env, b""), Err(Error::Crypto));

    let base_env = seal(&inf, kp.public(), b"secret", b"").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &psk, &base_env, b""),
        Err(Error::Crypto)
    );
}

#[test]
fn bad_bundle() {
    assert!(matches!(Psk::new(&KEY, b""), Err(Error::BadPsk)));
}
