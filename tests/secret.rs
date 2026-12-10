#![cfg(feature = "std")]

use wcp_core::{Error, KeyPair, Psk, Zeroizing, info, open_owned, open_psk_owned, seal, seal_psk};
use zeroize::Zeroize;

#[test]
fn open_owned_returns_plaintext() {
    let keys = KeyPair::generate();
    let ctx = info(b"app", b"secret").unwrap();
    let env = seal(&ctx, keys.public(), b"payload", b"aad").unwrap();

    let value: Zeroizing<Vec<u8>> = open_owned(&ctx, keys.private(), &env, b"aad").unwrap();
    assert_eq!(&*value, b"payload");
}

#[test]
fn open_owned_can_be_zeroized() {
    let keys = KeyPair::generate();
    let ctx = info(b"app", b"secret").unwrap();
    let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();

    let mut value = open_owned(&ctx, keys.private(), &env, b"").unwrap();
    value.zeroize();
    assert!(value.iter().all(|b| *b == 0));
}

#[test]
fn open_owned_rejects_tampered() {
    let keys = KeyPair::generate();
    let ctx = info(b"app", b"secret").unwrap();
    let mut env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
    let last = env.len() - 1;
    env[last] ^= 1;

    assert_eq!(
        open_owned(&ctx, keys.private(), &env, b""),
        Err(Error::Crypto)
    );
}

#[test]
fn open_psk_owned_roundtrip() {
    let keys = KeyPair::generate();
    let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
    let ctx = info(b"app", b"psk").unwrap();
    let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();

    let mut value = open_psk_owned(&ctx, keys.private(), &psk, &env, b"").unwrap();
    assert_eq!(&*value, b"payload");
    value.zeroize();
    assert!(value.iter().all(|b| *b == 0));

    let wrong = Psk::new(&[0x44; 32], b"device-1").unwrap();
    assert_eq!(
        open_psk_owned(&ctx, keys.private(), &wrong, &env, b""),
        Err(Error::Crypto)
    );
}

#[cfg(feature = "hybrid")]
#[test]
fn hybrid_open_owned_roundtrip() {
    use wcp_core::hybrid::{
        KeyPair as HybridKeyPair, open_owned as hybrid_open_owned,
        open_psk_owned as hybrid_open_psk_owned, seal as hybrid_seal, seal_psk as hybrid_seal_psk,
    };

    let keys = HybridKeyPair::generate();
    let ctx = info(b"app", b"hybrid").unwrap();

    let env = hybrid_seal(&ctx, keys.public(), b"payload", b"aad").unwrap();
    let mut value = hybrid_open_owned(&ctx, keys.private(), &env, b"aad").unwrap();
    assert_eq!(&*value, b"payload");
    value.zeroize();
    assert!(value.iter().all(|b| *b == 0));

    let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
    let env = hybrid_seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
    let mut value = hybrid_open_psk_owned(&ctx, keys.private(), &psk, &env, b"").unwrap();
    assert_eq!(&*value, b"payload");
    value.zeroize();
    assert!(value.iter().all(|b| *b == 0));
}
