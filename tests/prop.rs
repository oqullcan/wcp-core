#![cfg(feature = "std")]

use proptest::prelude::*;
use wcp_core::{
    ENC_LEN, Envelope, HEADER_LEN, KeyPair, Psk, TAG_LEN, VERSION, info, open, open_psk, seal,
    seal_psk,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn parse_never_panics(data in prop::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(env) = Envelope::parse(&data) {
            prop_assert_eq!(env.version(), VERSION);
            prop_assert_eq!(env.enc().len(), ENC_LEN);
            prop_assert!(env.ct().len() >= TAG_LEN);
            prop_assert_eq!(HEADER_LEN + env.enc().len() + env.ct().len(), data.len());
        }
    }

    #[test]
    fn roundtrip(
        pt in prop::collection::vec(any::<u8>(), 0..512),
        aad in prop::collection::vec(any::<u8>(), 0..64),
        context in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let keys = KeyPair::from_ikm(&[7; 32]).unwrap();
        let inf = info(b"prop", &context).unwrap();
        let env = seal(&inf, keys.public(), &pt, &aad).unwrap();
        prop_assert_eq!(open(&inf, keys.private(), &env, &aad).unwrap(), pt);
    }

    #[test]
    fn open_rejects_tamper(
        pt in prop::collection::vec(any::<u8>(), 1..256),
        pos in any::<prop::sample::Index>(),
    ) {
        let keys = KeyPair::from_ikm(&[9; 32]).unwrap();
        let inf = info(b"prop", b"tamper").unwrap();
        let mut env = seal(&inf, keys.public(), &pt, b"").unwrap();
        let i = pos.index(env.len());
        env[i] ^= 1;
        prop_assert!(open(&inf, keys.private(), &env, b"").is_err());
    }

    #[test]
    fn psk_roundtrip(
        pt in prop::collection::vec(any::<u8>(), 0..512),
        aad in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let keys = KeyPair::from_ikm(&[5; 32]).unwrap();
        let psk = Psk::new(&[6; 32], b"device").unwrap();
        let inf = info(b"prop", b"psk").unwrap();
        let env = seal_psk(&inf, keys.public(), &psk, &pt, &aad).unwrap();
        prop_assert_eq!(open_psk(&inf, keys.private(), &psk, &env, &aad).unwrap(), pt);
    }

    #[test]
    fn psk_wrong_key_rejected(
        pt in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let keys = KeyPair::from_ikm(&[5; 32]).unwrap();
        let psk = Psk::new(&[6; 32], b"device").unwrap();
        let wrong = Psk::new(&[8; 32], b"device").unwrap();
        let inf = info(b"prop", b"psk").unwrap();
        let env = seal_psk(&inf, keys.public(), &psk, &pt, b"").unwrap();
        prop_assert!(open_psk(&inf, keys.private(), &wrong, &env, b"").is_err());
    }
}
