#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{KeyPair, PrivateKey, PublicKey};

fuzz_target!(|data: &[u8]| {
    // every parser must reject arbitrary input without panicking
    if let Ok(pk) = PublicKey::from_bytes(data) {
        // a parsed public key must roundtrip through its raw bytes
        let again = PublicKey::from_bytes(pk.as_bytes()).expect("a parsed public key must reparse");
        assert_eq!(again, pk);
    }
    if let Ok(sk) = PrivateKey::from_seed(data) {
        // a parsed seed must roundtrip through its raw bytes
        let again = PrivateKey::from_seed(sk.as_seed()).expect("a parsed seed must reparse");
        assert_eq!(again.as_seed(), sk.as_seed());
    }
    if let Ok(kp) = KeyPair::from_seed(data) {
        let again =
            KeyPair::from_seed(kp.private().as_seed()).expect("a key pair seed must reparse");
        assert_eq!(again.public(), kp.public());
    }
    let _ = KeyPair::from_ikm(data);
});
