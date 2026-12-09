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
    assert!(matches!(Psk::new(&[], b""), Err(Error::BadPsk)));
    assert!(matches!(Psk::new(&[], b"id"), Err(Error::BadPsk)));
    assert!(matches!(Psk::new(&[1; 31], b"id"), Err(Error::BadPsk)));
    let long = vec![1u8; u16::MAX as usize + 1];
    assert!(matches!(Psk::new(&long, b"id"), Err(Error::BadLength)));
    assert!(matches!(Psk::new(&KEY, &long), Err(Error::BadLength)));
}

#[test]
fn export_psk() {
    let kp = KeyPair::from_ikm(&[6; 32]).unwrap();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk::new(&KEY, b"device-1").unwrap();
    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    wcp_core::export_psk(&inf, kp.private(), &psk, &env, b"ctx", &mut a).unwrap();
    wcp_core::export_psk(&inf, kp.private(), &psk, &env, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);

    // base export ignores the psk, so it derives a different secret
    wcp_core::export(&inf, kp.private(), &env, b"ctx", &mut b).unwrap();
    assert_ne!(a, b);

    let wrong = Psk::new(&KEY, b"device-2").unwrap();
    wcp_core::export_psk(&inf, kp.private(), &wrong, &env, b"ctx", &mut b).unwrap();
    assert_ne!(a, b);
}

#[test]
fn debug_redacts_key() {
    let psk = Psk::new(&[0x5a; 32], b"device-1").unwrap();
    let dbg = format!("{psk:?}");
    // the id is shown, the key is not: neither its decimal nor its hex form leaks.
    assert_eq!(
        dbg,
        r#"Psk { id: [100, 101, 118, 105, 99, 101, 45, 49], key: "<redacted>" }"#
    );
    assert!(!dbg.contains("90"));
    assert!(!dbg.contains("5a"));
}
