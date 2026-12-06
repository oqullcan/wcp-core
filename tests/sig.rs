#![cfg(feature = "sig")]

use wcp_core::{
    Error,
    sig::{SIG_LEN, SigKeyPair, VERIFY_LEN, verify},
};

#[test]
fn sign_and_verify() {
    let kp = SigKeyPair::from_seed(&[1; 32]);
    let pk = kp.public_bytes();
    assert_eq!(pk.len(), VERIFY_LEN);

    let sig = kp.sign(b"message");
    assert_eq!(sig.len(), SIG_LEN);

    verify(&pk, b"message", &sig).unwrap();
    assert_eq!(verify(&pk, b"other", &sig), Err(Error::BadSignature));
}

#[test]
fn bad_inputs() {
    let kp = SigKeyPair::from_seed(&[2; 32]);
    let pk = kp.public_bytes();
    let sig = kp.sign(b"message");

    assert_eq!(verify(&pk[..10], b"message", &sig), Err(Error::BadLength));
    assert_eq!(verify(&pk, b"message", &sig[..10]), Err(Error::BadLength));

    let other = SigKeyPair::from_seed(&[3; 32]);
    assert_eq!(
        verify(&other.public_bytes(), b"message", &sig),
        Err(Error::BadSignature)
    );
}
