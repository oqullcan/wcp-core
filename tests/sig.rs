#![cfg(feature = "sig")]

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

    assert!(matches!(
        KeyPair::from_seed(&[0; 10]),
        Err(Error::BadLength)
    ));
}
