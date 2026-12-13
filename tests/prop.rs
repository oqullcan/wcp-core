#![cfg(feature = "std")]

#[path = "support/rng.rs"]
mod rng;

use proptest::prelude::*;
use rng::Fixed;
use wcp_core::{
    ENC_LEN, Envelope, Error, HEADER_LEN, KeyPair, Psk, SuiteKind, TAG_LEN, VERSION, info, open,
    open_inout, open_psk, seal_psk_with_rng, seal_with_rng,
};

// enc length, stable name and kind for a suite this build parses.
fn suite_model(id: u8) -> Option<(usize, &'static str, SuiteKind)> {
    match id {
        wcp_core::SUITE => Some((ENC_LEN, "mlkem768", SuiteKind::MlKem768)),
        #[cfg(feature = "hybrid-inout")]
        wcp_core::hybrid::SUITE => Some((wcp_core::hybrid::ENC_LEN, "xwing", SuiteKind::XWing)),
        _ => None,
    }
}

fn suite_enc_len(id: u8) -> Option<usize> {
    suite_model(id).map(|(enc_len, _, _)| enc_len)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn parse_never_panics(data in prop::collection::vec(any::<u8>(), 0..4096)) {
        // the parser accepts suite 2 as well when hybrid-inout is enabled
        if let Ok(env) = Envelope::parse(&data) {
            prop_assert_eq!(env.version(), VERSION);
            let Some((expected_enc, expected_name, expected_kind)) = suite_model(env.suite())
            else {
                prop_assert!(false, "unexpected suite {}", env.suite());
                return Ok(());
            };
            prop_assert_eq!(env.enc().len(), expected_enc);
            prop_assert!(env.ct().len() >= TAG_LEN);
            prop_assert_eq!(HEADER_LEN + env.enc().len() + env.ct().len(), data.len());
            // metadata follows the same model as the boundary sweep.
            let meta = env.metadata();
            prop_assert_eq!(meta.version, VERSION);
            prop_assert_eq!(meta.suite, env.suite());
            prop_assert_eq!(meta.header_len, HEADER_LEN);
            prop_assert_eq!(meta.enc_len, expected_enc);
            prop_assert_eq!(meta.ct_len, env.ct().len());
            prop_assert_eq!(meta.ciphertext_len, meta.ct_len);
            prop_assert_eq!(meta.payload_len, meta.ct_len - TAG_LEN);
            prop_assert_eq!(meta.overhead, HEADER_LEN + expected_enc + TAG_LEN);
            prop_assert_eq!(meta.total, data.len());
            prop_assert_eq!(meta.min_padding, 0);
            prop_assert_eq!(meta.max_padding, 0);
            prop_assert_eq!(meta.suite_name(), expected_name);
            prop_assert_eq!(meta.suite_kind(), expected_kind);
            prop_assert_eq!(env.suite_kind(), expected_kind);
        }
    }

    #[test]
    fn parse_roundtrip(data in prop::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(env) = Envelope::parse(&data) {
            prop_assert_eq!(env.encode(), data);
        }
    }

    #[test]
    fn parse_accepts_exactly_the_grammar(
        suffix in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        let mut data = vec![VERSION, wcp_core::SUITE];
        data.extend_from_slice(&suffix);

        match Envelope::parse(&data) {
            Ok(env) => {
                prop_assert!(data.len() >= HEADER_LEN + ENC_LEN + TAG_LEN);
                prop_assert_eq!(env.version(), VERSION);
                prop_assert_eq!(env.suite(), wcp_core::SUITE);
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
    fn parse_error_precedence(
        b0 in any::<u8>(),
        b1 in any::<u8>(),
        data in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        // overwrite the header when present so every length, including 0 and
        // 1, is reachable with an arbitrary version byte
        let mut data = data;
        if !data.is_empty() {
            data[0] = b0;
        }
        if data.len() > 1 {
            data[1] = b1;
        }

        // pinned order: length, version, suite, length
        let expected = if data.len() < HEADER_LEN {
            Err(Error::BadLength)
        } else if data[0] != VERSION {
            Err(Error::BadVersion)
        } else {
            match suite_enc_len(data[1]) {
                None => Err(Error::BadSuite),
                Some(enc) if data.len() < HEADER_LEN + enc + TAG_LEN => Err(Error::BadLength),
                Some(_) => Ok(()),
            }
        };
        prop_assert_eq!(Envelope::parse(&data).map(|_| ()), expected);
    }

    #[test]
    fn open_never_panics(
        env in prop::collection::vec(any::<u8>(), 0..2048),
        seed in prop::collection::vec(any::<u8>(), 32..128),
        inf in prop::collection::vec(any::<u8>(), 0..64),
        aad in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let keys = KeyPair::from_ikm(&seed).unwrap();
        let psk = Psk::new(&[1; 32], b"id").unwrap();
        let _ = open(&inf, keys.private(), &env, &aad);
        let _ = open_psk(&inf, keys.private(), &psk, &env, &aad);
        let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
        let mut out = [0u8; 16];
        let _ = open_inout(&inf, keys.private(), &env, &aad, &mut aad_buf, &mut out);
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
        let inf = info(b"prop", b"tamper").unwrap();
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

    #[test]
    fn psk_roundtrip(
        pt in prop::collection::vec(any::<u8>(), 0..512),
        aad in prop::collection::vec(any::<u8>(), 0..64),
        seed in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let keys = KeyPair::from_ikm(&[5; 32]).unwrap();
        let psk = Psk::new(&[6; 32], b"device").unwrap();
        let inf = info(b"prop", b"psk").unwrap();
        let mut rng = Fixed::new(seed);
        let env = seal_psk_with_rng(&inf, keys.public(), &psk, &pt, &aad, &mut rng).unwrap();
        prop_assert_eq!(open_psk(&inf, keys.private(), &psk, &env, &aad).unwrap(), pt);
    }

    #[test]
    fn psk_wrong_key_rejected(
        pt in prop::collection::vec(any::<u8>(), 0..256),
        seed in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let keys = KeyPair::from_ikm(&[5; 32]).unwrap();
        let psk = Psk::new(&[6; 32], b"device").unwrap();
        let wrong = Psk::new(&[8; 32], b"device").unwrap();
        let inf = info(b"prop", b"psk").unwrap();
        let mut rng = Fixed::new(seed);
        let env = seal_psk_with_rng(&inf, keys.public(), &psk, &pt, b"", &mut rng).unwrap();
        prop_assert_eq!(
            open_psk(&inf, keys.private(), &wrong, &env, b""),
            Err(Error::Crypto)
        );
    }
}
