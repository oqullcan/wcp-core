#![cfg(all(feature = "std", feature = "hybrid"))]

#[path = "support/rng.rs"]
mod rng;

use proptest::prelude::*;
use rng::Fixed;
use wcp_core::{
    Envelope, Error, HEADER_LEN, TAG_LEN, VERSION, hybrid,
    hybrid::{ENC_LEN, KeyPair, open, seal_with_rng},
    info,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn parse_never_panics(data in prop::collection::vec(any::<u8>(), 0..4096)) {
        // the parser accepts both suites when hybrid is enabled
        if let Ok(env) = Envelope::parse(&data) {
            prop_assert_eq!(env.version(), VERSION);
            match env.suite() {
                wcp_core::SUITE => prop_assert_eq!(env.enc().len(), wcp_core::ENC_LEN),
                hybrid::SUITE => prop_assert_eq!(env.enc().len(), ENC_LEN),
                other => prop_assert!(false, "unexpected suite {}", other),
            }
            prop_assert!(env.ct().len() >= TAG_LEN);
            prop_assert_eq!(HEADER_LEN + env.enc().len() + env.ct().len(), data.len());
        }
    }

    #[test]
    fn parse_accepts_exactly_the_grammar(
        suffix in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        let mut data = vec![VERSION, hybrid::SUITE];
        data.extend_from_slice(&suffix);

        match Envelope::parse(&data) {
            Ok(env) => {
                prop_assert!(data.len() >= HEADER_LEN + ENC_LEN + TAG_LEN);
                prop_assert_eq!(env.version(), VERSION);
                prop_assert_eq!(env.suite(), hybrid::SUITE);
                // enc is exactly ENC_LEN, ct is everything after it
                prop_assert_eq!(env.enc(), &suffix[..ENC_LEN]);
                prop_assert_eq!(env.ct(), &suffix[ENC_LEN..]);
            }
            Err(e) => {
                prop_assert_eq!(e, Error::BadLength);
                prop_assert!(data.len() < HEADER_LEN + ENC_LEN + TAG_LEN);
            }
        }
    }

    #[test]
    fn roundtrip(
        pt in prop::collection::vec(any::<u8>(), 0..512),
        aad in prop::collection::vec(any::<u8>(), 0..64),
        context in prop::collection::vec(any::<u8>(), 0..64),
        seed in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let keys = KeyPair::from_ikm(&[7; 32]).unwrap();
        let inf = info(b"prop", &context).unwrap();
        let mut rng = Fixed::new(seed);
        let env = seal_with_rng(&inf, keys.public(), &pt, &aad, &mut rng).unwrap();
        prop_assert_eq!(open(&inf, keys.private(), &env, &aad).unwrap(), pt);
    }

    #[test]
    fn open_rejects_tamper(
        pt in prop::collection::vec(any::<u8>(), 1..256),
        pos in any::<prop::sample::Index>(),
        seed in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let keys = KeyPair::from_ikm(&[9; 32]).unwrap();
        let inf = info(b"prop", b"hybrid-tamper").unwrap();
        let mut rng = Fixed::new(seed);
        let mut env = seal_with_rng(&inf, keys.public(), &pt, b"", &mut rng).unwrap();
        let i = pos.index(env.len());
        env[i] ^= 1;
        // a header flip is rejected by parsing; anything else is an aead failure.
        let expected = if i == 0 {
            Error::BadVersion
        } else if i == 1 {
            Error::BadSuite
        } else {
            Error::Crypto
        };
        prop_assert_eq!(open(&inf, keys.private(), &env, b""), Err(expected));
    }
}
