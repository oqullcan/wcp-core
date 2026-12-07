#![cfg(feature = "std")]
#![cfg(feature = "hybrid")]

use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{
    Error,
    hybrid::{
        ENC_LEN, KeyPair, PrivateKey, PublicKey, SUITE, export, open as h_open, seal as h_seal,
    },
    info, open, seal,
};

struct Fixed {
    bytes: [u8; 32],
    pos: usize,
}

impl TryRng for Fixed {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for b in dst {
            *b = self.bytes[self.pos];
            self.pos = (self.pos + 1) % self.bytes.len();
        }
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

#[test]
fn roundtrip() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"hybrid").unwrap();
    let env = h_seal(&inf, kp.public(), b"secret", b"aad").unwrap();
    assert_eq!(env[1], SUITE);
    assert_eq!(h_open(&inf, kp.private(), &env, b"aad").unwrap(), b"secret");
}

#[test]
fn suites_do_not_mix() {
    let hkp = KeyPair::generate();
    let kp = wcp_core::KeyPair::generate();
    let inf = info(b"app", b"mix").unwrap();

    let henv = h_seal(&inf, hkp.public(), b"secret", b"").unwrap();
    assert_eq!(open(&inf, kp.private(), &henv, b""), Err(Error::BadSuite));
    assert_eq!(
        wcp_core::open_inout(&inf, kp.private(), &henv, b"", &mut [0; 2], &mut [0; 5]),
        Err(Error::BadSuite)
    );
    assert_eq!(
        wcp_core::open_psk(
            &inf,
            kp.private(),
            &wcp_core::Psk::new(&[1; 32], b"id").unwrap(),
            &henv,
            b""
        ),
        Err(Error::BadSuite)
    );
    assert_eq!(
        wcp_core::export(&inf, kp.private(), &henv, b"ctx", &mut [0; 32]),
        Err(Error::BadSuite)
    );

    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();
    assert_eq!(h_open(&inf, hkp.private(), &env, b""), Err(Error::BadSuite));
    assert_eq!(
        export(&inf, hkp.private(), &env, b"ctx", &mut [0; 32]),
        Err(Error::BadSuite)
    );
}

#[test]
fn tampered_and_wrong_key() {
    let kp = KeyPair::generate();
    let other = KeyPair::generate();
    let inf = info(b"app", b"hybrid").unwrap();
    let mut env = h_seal(&inf, kp.public(), b"secret", b"aad").unwrap();

    let last = env.len() - 1;
    env[last] ^= 1;
    assert_eq!(h_open(&inf, kp.private(), &env, b"aad"), Err(Error::Crypto));

    let env = h_seal(&inf, kp.public(), b"secret", b"aad").unwrap();
    assert_eq!(
        h_open(&inf, other.private(), &env, b"aad"),
        Err(Error::Crypto)
    );
    assert_eq!(
        h_open(&inf, kp.private(), &env, b"other"),
        Err(Error::Crypto)
    );
}

#[test]
fn ikm_min_length() {
    assert!(matches!(KeyPair::from_ikm(&[]), Err(Error::BadLength)));
    assert!(matches!(KeyPair::from_ikm(&[1]), Err(Error::BadLength)));
    assert!(matches!(KeyPair::from_ikm(&[1; 31]), Err(Error::BadLength)));
    assert!(KeyPair::from_ikm(&[1; 32]).is_ok());
    assert!(KeyPair::from_ikm(&[1; 64]).is_ok());
}

#[test]
fn keys() {
    let a = KeyPair::from_ikm(&[5; 32]).unwrap();
    let b = KeyPair::from_seed(a.private().as_seed()).unwrap();
    assert_eq!(a.public(), b.public());

    assert_eq!(PublicKey::from_bytes(&[0; 10]), Err(Error::BadLength));
    assert!(matches!(
        PrivateKey::from_seed(&[0; 10]),
        Err(Error::BadLength)
    ));
}

#[test]
fn fixed_vector() {
    let kp = KeyPair::from_ikm(&[0x66; 32]).unwrap();
    let inf = info(b"app", b"hybrid-vector").unwrap();
    let mut rng = Fixed {
        bytes: [0x77; 32],
        pos: 0,
    };
    let env = wcp_core::hybrid::seal_with_rng(&inf, kp.public(), b"hello", b"", &mut rng).unwrap();
    assert_eq!(env.len(), 2 + ENC_LEN + 5 + 16);
    let data = include_str!("data/hybrid.txt");
    let field = |k: &str| {
        let line = data.lines().find(|l| l.starts_with(k)).unwrap();
        hex::decode(&line[k.len()..]).unwrap()
    };
    assert_eq!(kp.private().as_seed(), field("SK="));
    assert_eq!(kp.public().as_bytes(), field("PK="));
    assert_eq!(inf, field("INFO="));
    assert_eq!(env, field("ENV="));
    assert_eq!(h_open(&inf, kp.private(), &env, b"").unwrap(), b"hello");

    let mut out = [0u8; 32];
    export(&inf, kp.private(), &env, b"ctx", &mut out).unwrap();
    let mut out2 = [0u8; 32];
    export(&inf, kp.private(), &env, b"ctx", &mut out2).unwrap();
    assert_eq!(out, out2);
}
