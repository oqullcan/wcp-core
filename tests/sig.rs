#![cfg(feature = "sig")]

#[path = "support/rng.rs"]
mod rng;

use rng::Fixed;
use wcp_core::{
    Error,
    sig::{KeyPair, SIG_LEN, VERIFY_LEN, verify, verify_with_context},
};

#[test]
fn sign_and_verify() {
    let kp = KeyPair::from_seed(&[1; 32]).unwrap();
    let pk = kp.verifying_key();
    assert_eq!(pk.len(), VERIFY_LEN);

    let sig = kp.sign(b"message").unwrap();
    assert_eq!(sig.len(), SIG_LEN);

    verify(&pk, b"message", &sig).unwrap();
    assert_eq!(verify(&pk, b"other", &sig), Err(Error::BadSignature));
}

#[test]
fn context_separates_uses() {
    let kp = KeyPair::from_seed(&[4; 32]).unwrap();
    let pk = kp.verifying_key();

    let sig = kp.sign_with_context(b"message", b"myapp/v1").unwrap();
    verify_with_context(&pk, b"message", b"myapp/v1", &sig).unwrap();
    assert_eq!(
        verify_with_context(&pk, b"message", b"other", &sig),
        Err(Error::BadSignature)
    );
    assert_eq!(verify(&pk, b"message", &sig), Err(Error::BadSignature));

    let long = [0u8; 256];
    assert_eq!(
        kp.sign_with_context(b"message", &long),
        Err(Error::BadLength)
    );
    assert_eq!(
        verify_with_context(&pk, b"message", &long, &sig),
        Err(Error::BadLength)
    );
}

#[test]
fn bad_inputs() {
    let kp = KeyPair::from_seed(&[2; 32]).unwrap();
    let pk = kp.verifying_key();
    let sig = kp.sign(b"message").unwrap();

    assert_eq!(verify(&pk[..10], b"message", &sig), Err(Error::BadLength));
    assert_eq!(verify(&pk, b"message", &sig[..10]), Err(Error::BadLength));

    let other = KeyPair::from_seed(&[3; 32]).unwrap();
    assert_eq!(
        verify(&other.verifying_key(), b"message", &sig),
        Err(Error::BadSignature)
    );

    assert_eq!(KeyPair::from_seed(&[0; 10]).err(), Some(Error::BadLength));
}

#[test]
fn generate_with_rng_is_reproducible() {
    // a long non-repeating stream so advancing the rng changes the next key.
    let stream: Vec<u8> = (0..=255).collect();
    let mut a = Fixed::new(stream.clone());
    let mut b = Fixed::new(stream);
    let ka = wcp_core::KeyPair::generate_with_rng(&mut a);
    let kb = wcp_core::KeyPair::generate_with_rng(&mut b);
    assert_eq!(ka.public(), kb.public());

    // advancing the stream changes the key.
    let kc = wcp_core::KeyPair::generate_with_rng(&mut a);
    assert_ne!(ka.public(), kc.public());

    // the private seed rebuilds the same pair.
    let again = wcp_core::KeyPair::from_seed(ka.private().as_seed()).unwrap();
    assert_eq!(ka.public(), again.public());
}

#[test]
fn sign_is_deterministic() {
    let kp = KeyPair::from_seed(&[5; 32]).unwrap();
    assert_eq!(kp.sign(b"message").unwrap(), kp.sign(b"message").unwrap());
    assert_eq!(
        kp.sign_with_context(b"message", b"ctx").unwrap(),
        kp.sign_with_context(b"message", b"ctx").unwrap()
    );
}

#[test]
fn context_boundary() {
    let kp = KeyPair::from_seed(&[6; 32]).unwrap();
    let pk = kp.verifying_key();

    // 255 bytes is the accepted maximum.
    let ctx = [0x7u8; 255];
    let sig = kp.sign_with_context(b"message", &ctx).unwrap();
    verify_with_context(&pk, b"message", &ctx, &sig).unwrap();

    // one byte more is rejected by both sign and verify.
    let too_long = [0x7u8; 256];
    assert_eq!(
        kp.sign_with_context(b"message", &too_long),
        Err(Error::BadLength)
    );
    assert_eq!(
        verify_with_context(&pk, b"message", &too_long, &sig),
        Err(Error::BadLength)
    );
}
