#![cfg(feature = "std")]

use wcp_core::{Error, KeyPair, Psk, Zeroizing, info, open_owned, open_psk_owned, seal, seal_psk};
use zeroize::Zeroize;

/// records zeroization through a shared flag.
struct Probe(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Zeroize for Probe {
    fn zeroize(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn zeroize_crate_zeroizing_wipes_on_drop() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // the flag observes the type's documented drop behavior without reading
    // freed memory: dropping `Zeroizing` must call `Zeroize` on its value.
    let flag = Arc::new(AtomicBool::new(false));
    {
        let value = Zeroizing::new(Probe(Arc::clone(&flag)));
        assert!(!flag.load(Ordering::SeqCst));
        drop(value);
    }
    assert!(
        flag.load(Ordering::SeqCst),
        "Zeroizing did not zeroize on drop"
    );
}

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

#[test]
fn seed_zeroizing_matches_as_seed() {
    let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
    let seed = keys.private().seed_zeroizing();
    assert_eq!(seed.len(), wcp_core::PRIVATE_SEED_LEN);
    assert_eq!(&*seed, keys.private().as_seed());

    // the copy is independent: it rebuilds the same key pair.
    let same = KeyPair::from_seed(&*seed).unwrap();
    assert_eq!(same.public(), keys.public());
    assert_eq!(same.private().as_seed(), &*seed);
}

#[cfg(feature = "hybrid")]
#[test]
fn hybrid_seed_zeroizing_matches_as_seed() {
    let keys = wcp_core::hybrid::KeyPair::from_ikm(&[0x42; 32]).unwrap();
    let seed = keys.private().seed_zeroizing();
    assert_eq!(seed.len(), wcp_core::hybrid::PRIVATE_SEED_LEN);
    assert_eq!(seed.len(), 32);
    assert_eq!(&*seed, keys.private().as_seed());

    let same = wcp_core::hybrid::KeyPair::from_seed(&*seed).unwrap();
    assert_eq!(same.public(), keys.public());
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
