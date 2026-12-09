#![cfg(feature = "std")]
#![cfg(feature = "hybrid")]

use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{
    Error, HEADER_LEN, Psk, TAG_LEN,
    hybrid::{
        ENC_LEN, KeyPair, PrivateKey, PublicKey, SUITE, export, export_psk, open as h_open,
        open_inout, open_psk, seal as h_seal, seal_inout_with_rng, seal_psk, seal_psk_with_rng,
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
fn failed_open_leaves_no_plaintext() {
    // canary: relies on the aead checking the tag before decrypting
    let kp = KeyPair::from_ikm(&[3; 32]).unwrap();
    let inf = info(b"app", b"buffer").unwrap();
    let pt = b"top secret plaintext";
    let env = h_seal(&inf, kp.public(), pt, b"").unwrap();

    let mut bad = env.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;

    assert!(h_open(&inf, kp.private(), &bad, b"").is_err());

    let mut out = [0xaa; 20];
    let mut aad_buf = [0u8; 2];
    assert!(open_inout(&inf, kp.private(), &bad, b"", &mut aad_buf, &mut out).is_err());
    assert!(!out.windows(pt.len()).any(|w| w == pt));
    assert_eq!(out, [0u8; 20]);
}

#[test]
fn low_order_x25519_component_rejected() {
    let kp = KeyPair::from_ikm(&[0x21; 32]).unwrap();
    let mut pk = kp.public().as_bytes().to_vec();
    let n = pk.len();
    // x-wing public key is ml-kem ek || x25519 pk
    pk[n - 32..].fill(0);

    let pk = match PublicKey::from_bytes(&pk) {
        Ok(pk) => pk,
        Err(_) => return, // rejected at parse
    };
    let inf = info(b"app", b"low-order").unwrap();
    match h_seal(&inf, &pk, b"x", b"") {
        Err(_) => {} // rejected at encapsulation
        Ok(env) => assert_eq!(h_open(&inf, kp.private(), &env, b""), Err(Error::Crypto)),
    }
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

const PSK_KEY: [u8; 32] = [9; 32];

#[test]
fn psk_roundtrip() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"hybrid-psk").unwrap();
    let psk = Psk::new(&PSK_KEY, b"device-1").unwrap();

    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"aad").unwrap();
    assert_eq!(env[1], SUITE);
    assert_eq!(
        open_psk(&inf, kp.private(), &psk, &env, b"aad").unwrap(),
        b"secret"
    );

    let mut rng = Fixed {
        bytes: [0x55; 32],
        pos: 0,
    };
    let env2 = seal_psk_with_rng(&inf, kp.public(), &psk, b"secret", b"aad", &mut rng).unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &psk, &env2, b"aad").unwrap(),
        b"secret"
    );
}

#[test]
fn wrong_psk_or_id_rejected() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"hybrid-psk").unwrap();
    let psk = Psk::new(&PSK_KEY, b"device-1").unwrap();
    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let wrong_key = Psk::new(&[8; 32], b"device-1").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &wrong_key, &env, b""),
        Err(Error::Crypto)
    );

    let wrong_id = Psk::new(&PSK_KEY, b"device-2").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &wrong_id, &env, b""),
        Err(Error::Crypto)
    );
}

#[test]
fn base_vs_psk_mode_mismatch() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"hybrid-psk").unwrap();
    let psk = Psk::new(&PSK_KEY, b"device-1").unwrap();

    let psk_env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();
    assert_eq!(
        h_open(&inf, kp.private(), &psk_env, b""),
        Err(Error::Crypto)
    );

    let base_env = h_seal(&inf, kp.public(), b"secret", b"").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &psk, &base_env, b""),
        Err(Error::Crypto)
    );
}

#[test]
fn export_psk_differs_from_base() {
    let kp = KeyPair::from_ikm(&[6; 32]).unwrap();
    let inf = info(b"app", b"hybrid-psk").unwrap();
    let psk = Psk::new(&PSK_KEY, b"device-1").unwrap();
    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    export_psk(&inf, kp.private(), &psk, &env, b"ctx", &mut a).unwrap();
    export_psk(&inf, kp.private(), &psk, &env, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);

    // base export ignores the psk, so it derives a different secret
    export(&inf, kp.private(), &env, b"ctx", &mut b).unwrap();
    assert_ne!(a, b);

    let wrong = Psk::new(&PSK_KEY, b"device-2").unwrap();
    export_psk(&inf, kp.private(), &wrong, &env, b"ctx", &mut b).unwrap();
    assert_ne!(a, b);
}

#[test]
fn inout_roundtrip() {
    let kp = KeyPair::from_ikm(&[0x33; 32]).unwrap();
    let inf = info(b"app", b"hybrid-inout").unwrap();
    let pt = b"payload";
    let mut aad_buf = [0u8; HEADER_LEN + 3];
    let mut env_buf = vec![0u8; HEADER_LEN + ENC_LEN + pt.len() + TAG_LEN];
    let mut rng = Fixed {
        bytes: [0x44; 32],
        pos: 0,
    };

    let n = seal_inout_with_rng(
        &inf,
        kp.public(),
        pt,
        b"aad",
        &mut aad_buf,
        &mut env_buf,
        &mut rng,
    )
    .unwrap();
    assert_eq!(n, env_buf.len());
    assert_eq!(env_buf[1], SUITE);

    let mut out = vec![0u8; pt.len()];
    let mut aad_buf2 = [0u8; HEADER_LEN + 3];
    let m = open_inout(
        &inf,
        kp.private(),
        &env_buf[..n],
        b"aad",
        &mut aad_buf2,
        &mut out,
    )
    .unwrap();
    assert_eq!(&out[..m], pt);

    let alloc_env = h_seal(&inf, kp.public(), pt, b"aad").unwrap();
    let m = open_inout(
        &inf,
        kp.private(),
        &alloc_env,
        b"aad",
        &mut aad_buf2,
        &mut out,
    )
    .unwrap();
    assert_eq!(m, pt.len());
    assert_eq!(&out[..m], pt);
}

#[test]
fn inout_buffer_errors() {
    let kp = KeyPair::from_ikm(&[0x55; 32]).unwrap();
    let inf = info(b"app", b"hybrid-inout").unwrap();
    let mut aad_buf = [0u8; HEADER_LEN];
    let mut rng = Fixed {
        bytes: [0x66; 32],
        pos: 0,
    };

    assert_eq!(
        seal_inout_with_rng(
            &inf,
            kp.public(),
            b"x",
            b"",
            &mut aad_buf,
            &mut [0u8; 10],
            &mut rng
        ),
        Err(Error::BadLength)
    );
    assert_eq!(
        seal_inout_with_rng(
            &inf,
            kp.public(),
            b"x",
            b"a",
            &mut [0u8; HEADER_LEN],
            &mut vec![0u8; HEADER_LEN + ENC_LEN + 1 + TAG_LEN],
            &mut rng
        ),
        Err(Error::BadLength)
    );

    let env = h_seal(&inf, kp.public(), b"x", b"").unwrap();
    assert_eq!(
        open_inout(&inf, kp.private(), &env, b"", &mut aad_buf, &mut [0u8; 0]),
        Err(Error::BadLength)
    );
}

#[test]
fn psk_and_inout_suite_mixing() {
    let hkp = KeyPair::generate();
    let kp = wcp_core::KeyPair::generate();
    let inf = info(b"app", b"hybrid-mix").unwrap();
    let psk = Psk::new(&[1; 32], b"id").unwrap();

    let henv = seal_psk(&inf, hkp.public(), &psk, b"secret", b"").unwrap();
    assert_eq!(
        wcp_core::open_psk(&inf, kp.private(), &psk, &henv, b""),
        Err(Error::BadSuite)
    );
    assert_eq!(
        wcp_core::export_psk(&inf, kp.private(), &psk, &henv, b"ctx", &mut [0; 32]),
        Err(Error::BadSuite)
    );

    let env = wcp_core::seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();
    assert_eq!(
        open_psk(&inf, hkp.private(), &psk, &env, b""),
        Err(Error::BadSuite)
    );
    assert_eq!(
        export_psk(&inf, hkp.private(), &psk, &env, b"ctx", &mut [0; 32]),
        Err(Error::BadSuite)
    );
    assert_eq!(
        open_inout(
            &inf,
            hkp.private(),
            &env,
            b"",
            &mut [0u8; HEADER_LEN],
            &mut [0u8; 1]
        ),
        Err(Error::BadSuite)
    );
}
