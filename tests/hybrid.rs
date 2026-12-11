#![cfg(feature = "std")]
#![cfg(feature = "hybrid")]

#[allow(dead_code)]
mod support;

use support::{fixture, rng::Fixed};
use wcp_core::{
    Error, HEADER_LEN, Psk, TAG_LEN,
    hybrid::{
        ENC_LEN, KeyPair, PrivateKey, PublicKey, SUITE, export, export_psk, open as h_open,
        open_inout, open_psk, seal as h_seal, seal_inout_with_rng, seal_psk, seal_psk_with_rng,
    },
    info, open, seal,
};

struct Hybrid {
    kp: KeyPair,
}

impl fixture::Fixture for Hybrid {
    fn suite(&self) -> u8 {
        SUITE
    }

    fn seal(&self, info: &[u8], pt: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        h_seal(info, self.kp.public(), pt, aad)
    }

    fn open(&self, info: &[u8], env: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        h_open(info, self.kp.private(), env, aad)
    }
}

#[test]
fn roundtrip() {
    let f = Hybrid {
        kp: KeyPair::generate(),
    };
    fixture::roundtrip(&f, &info(b"app", b"hybrid").unwrap());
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
    let f = Hybrid {
        kp: KeyPair::generate(),
    };
    let other = KeyPair::generate();
    let inf = info(b"app", b"hybrid").unwrap();

    fixture::tamper_rejected(&f, &inf);

    let env = h_seal(&inf, f.kp.public(), b"secret", b"aad").unwrap();
    assert_eq!(
        h_open(&inf, other.private(), &env, b"aad"),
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

    assert_eq!(h_open(&inf, kp.private(), &bad, b""), Err(Error::Crypto));

    let mut out = [0xaa; 20];
    let mut aad_buf = [0u8; 2];
    assert_eq!(
        open_inout(&inf, kp.private(), &bad, b"", &mut aad_buf, &mut out),
        Err(Error::Crypto)
    );
    assert!(!out.windows(pt.len()).any(|w| w == pt));
    assert_eq!(out, [0u8; 20]);
}

/// `open` must fail with `Crypto`, and `open_inout` must fail the same way and
/// leave its sentinel-filled output buffer zeroed.
fn assert_hybrid_crypto(name: &str, info: &[u8], sk: &PrivateKey, aad: &[u8], bytes: &[u8]) {
    assert_eq!(h_open(info, sk, bytes, aad), Err(Error::Crypto), "{name}");

    let out_len = bytes.len() - HEADER_LEN - ENC_LEN - TAG_LEN;
    let mut out = vec![0xaa; out_len];
    let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];

    assert_eq!(
        open_inout(info, sk, bytes, aad, &mut aad_buf, &mut out),
        Err(Error::Crypto),
        "{name}"
    );
    assert!(out.iter().all(|&b| b == 0), "{name}: output not zeroed");
}

#[test]
fn tamper_matrix() {
    let kp = KeyPair::from_ikm(&[0x23; 32]).unwrap();
    let inf = info(b"app", b"hybrid-tamper").unwrap();
    let aad = b"aad";
    let base = h_seal(&inf, kp.public(), b"hybrid payload", aad).unwrap();
    let len = base.len();
    let tag_start = len - TAG_LEN;
    let min = HEADER_LEN + ENC_LEN + TAG_LEN;

    let regions = [
        ("enc", HEADER_LEN, HEADER_LEN + ENC_LEN),
        ("ct", HEADER_LEN + ENC_LEN, tag_start),
        ("tag", tag_start, len),
    ];
    for (region, start, end) in regions {
        for (which, index) in [
            ("first", start),
            ("middle", start + (end - start) / 2),
            ("last", end - 1),
        ] {
            let mut bytes = base.clone();
            bytes[index] ^= 0x01;
            assert_hybrid_crypto(
                &format!("{region} {which}"),
                &inf,
                kp.private(),
                aad,
                &bytes,
            );
        }
    }

    // every truncation: BadLength until the envelope parses, Crypto after.
    for cut in (HEADER_LEN + 1)..len {
        let bytes = &base[..cut];
        if cut < min {
            assert_eq!(
                h_open(&inf, kp.private(), bytes, aad),
                Err(Error::BadLength),
                "truncated to {cut}"
            );
            let mut out = Vec::new();
            let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
            assert_eq!(
                open_inout(&inf, kp.private(), bytes, aad, &mut aad_buf, &mut out),
                Err(Error::BadLength),
                "truncated to {cut} (inout)"
            );
        } else {
            assert_hybrid_crypto(
                &format!("truncated to {cut}"),
                &inf,
                kp.private(),
                aad,
                bytes,
            );
        }
    }

    let mut appended = base.clone();
    appended.push(0x00);
    assert_hybrid_crypto("appended", &inf, kp.private(), aad, &appended);
}

#[test]
fn low_order_x25519_public_key() {
    let kp = KeyPair::from_ikm(&[0x21; 32]).unwrap();
    let mut pk = kp.public().as_bytes().to_vec();
    let n = pk.len();
    // x-wing public key is ml-kem ek || x25519 pk
    pk[n - 32..].fill(0);

    // parsing checks the length and the ml-kem component, not x25519: the
    // all-zero point is accepted.
    let low = PublicKey::from_bytes(&pk).expect("zero x25519 component parses as a public key");

    let inf = info(b"app", b"low-order").unwrap();
    // encapsulation does not validate the recipient x25519 component either:
    // the sender's x25519 shared secret with the low-order point is all zeros.
    let env = h_seal(&inf, &low, b"x", b"")
        .expect("encapsulation does not validate the x25519 component");

    // the recipient derives a different, non-zero x25519 secret with its
    // honest key, so the derived aead key differs and opening fails.
    assert_eq!(h_open(&inf, kp.private(), &env, b""), Err(Error::Crypto));
    let mut out = [0u8; 1];
    let mut aad_buf = [0u8; HEADER_LEN];
    assert_eq!(
        open_inout(&inf, kp.private(), &env, b"", &mut aad_buf, &mut out),
        Err(Error::Crypto)
    );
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
    let mut rng = Fixed::new(vec![0x77; 32]);
    let env = wcp_core::hybrid::seal_with_rng(&inf, kp.public(), b"hello", b"", &mut rng).unwrap();
    assert_eq!(env.len(), 2 + ENC_LEN + 5 + 16);
    let data = include_str!("data/hybrid.txt");
    assert_eq!(
        kp.private().as_seed(),
        support::field(data, "SK").as_slice()
    );
    assert_eq!(
        kp.public().as_bytes(),
        support::field(data, "PK").as_slice()
    );
    assert_eq!(inf, support::field(data, "INFO"));
    assert_eq!(env, support::field(data, "ENV"));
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

    let mut rng = Fixed::new(vec![0x55; 32]);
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
    let mut rng = Fixed::new(vec![0x44; 32]);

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
    let mut rng = Fixed::new(vec![0x66; 32]);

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
