#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{Error, KeyPair, PrivateKey, PublicKey};

// deterministic rng for generate_with_rng
struct FixedRng(u64);

impl FixedRng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn step(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

impl TryRng for FixedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.step() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.step())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.step().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}

// a wrong length is always BadLength, a right length can only be BadKey
fn length_or_key(err: Error, len: usize, expected: usize) {
    let want = if len == expected {
        Error::BadKey
    } else {
        Error::BadLength
    };
    assert_eq!(err, want, "len {len}, expected {expected}");
}

fn base_public(data: &[u8]) {
    match PublicKey::from_bytes(data) {
        Ok(pk) => {
            let again =
                PublicKey::from_bytes(pk.as_bytes()).expect("a parsed public key must reparse");
            assert_eq!(again, pk);
        }
        Err(err) => length_or_key(err, data.len(), wcp_core::PUBLIC_LEN),
    }
}

fn base_private(data: &[u8]) {
    match PrivateKey::from_seed(data) {
        Ok(sk) => {
            let again = PrivateKey::from_seed(sk.as_seed()).expect("a parsed seed must reparse");
            assert_eq!(again.as_seed(), sk.as_seed());
        }
        Err(err) => length_or_key(err, data.len(), wcp_core::PRIVATE_SEED_LEN),
    }
}

fn base_pair(data: &[u8]) {
    match KeyPair::from_seed(data) {
        Ok(kp) => {
            let again =
                KeyPair::from_seed(kp.private().as_seed()).expect("a key pair seed must reparse");
            assert_eq!(again.public(), kp.public());
        }
        Err(err) => length_or_key(err, data.len(), wcp_core::PRIVATE_SEED_LEN),
    }
    match KeyPair::from_ikm(data) {
        Ok(_) => assert!(data.len() >= 32, "from_ikm accepts at least 32 bytes"),
        Err(err) => {
            assert_eq!(err, Error::BadLength);
            assert!(data.len() < 32, "from_ikm only fails below 32 bytes");
        }
    }
}

fn hybrid_public(data: &[u8]) {
    match wcp_core::hybrid::PublicKey::from_bytes(data) {
        Ok(pk) => {
            let again = wcp_core::hybrid::PublicKey::from_bytes(pk.as_bytes())
                .expect("a parsed hybrid public key must reparse");
            assert_eq!(again, pk);
        }
        Err(err) => length_or_key(err, data.len(), wcp_core::hybrid::PUBLIC_LEN),
    }
}

fn hybrid_private(data: &[u8]) {
    match wcp_core::hybrid::PrivateKey::from_seed(data) {
        Ok(sk) => {
            let again = wcp_core::hybrid::PrivateKey::from_seed(sk.as_seed())
                .expect("a parsed hybrid seed must reparse");
            assert_eq!(again.as_seed(), sk.as_seed());
        }
        Err(err) => length_or_key(err, data.len(), wcp_core::hybrid::PRIVATE_SEED_LEN),
    }
}

fn hybrid_pair(data: &[u8]) {
    match wcp_core::hybrid::KeyPair::from_seed(data) {
        Ok(kp) => {
            let again = wcp_core::hybrid::KeyPair::from_seed(kp.private().as_seed())
                .expect("a hybrid key pair seed must reparse");
            assert_eq!(again.public(), kp.public());
        }
        Err(err) => length_or_key(err, data.len(), wcp_core::hybrid::PRIVATE_SEED_LEN),
    }
    match wcp_core::hybrid::KeyPair::from_ikm(data) {
        Ok(_) => assert!(
            data.len() >= 32,
            "hybrid from_ikm accepts at least 32 bytes"
        ),
        Err(err) => {
            assert_eq!(err, Error::BadLength);
            assert!(data.len() < 32, "hybrid from_ikm only fails below 32 bytes");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // every parser must reject arbitrary input without panicking
    base_public(data);
    base_private(data);
    base_pair(data);
    hybrid_public(data);
    hybrid_private(data);
    hybrid_pair(data);

    // caller-provided randomness: the generated seed must rebuild the key
    let mut rng = FixedRng::new(0x9e37_79b9_7f4a_7c15);
    let kp = KeyPair::generate_with_rng(&mut rng);
    assert_eq!(kp.public().as_bytes().len(), wcp_core::PUBLIC_LEN);
    let again = KeyPair::from_seed(kp.private().as_seed()).expect("generated seed must parse");
    assert_eq!(again.public(), kp.public());

    let hkp = wcp_core::hybrid::KeyPair::generate_with_rng(&mut rng);
    assert_eq!(hkp.public().as_bytes().len(), wcp_core::hybrid::PUBLIC_LEN);
    let again = wcp_core::hybrid::KeyPair::from_seed(hkp.private().as_seed())
        .expect("generated hybrid seed must parse");
    assert_eq!(again.public(), hkp.public());
});
