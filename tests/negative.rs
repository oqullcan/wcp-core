#![cfg(feature = "std")]

mod support;

use support::field;

use wcp_core::{
    ENC_LEN, Envelope, Error, HEADER_LEN, KeyPair, PUBLIC_LEN, PrivateKey, Psk, PublicKey, SUITE,
    SuiteKind, TAG_LEN, VERSION, info, open, open_inout, open_psk, seal_psk,
};

#[cfg(feature = "hybrid")]
use wcp_core::hybrid;

const ENV: &str = include_str!("data/env.txt");

fn valid_envelope() -> Vec<u8> {
    field(ENV, "enc")
}

/// header plus `body` zero bytes.
fn framed(version: u8, suite: u8, body: usize) -> Vec<u8> {
    let mut bytes = vec![version, suite];
    bytes.extend(vec![0u8; body]);
    bytes
}

#[test]
fn parse_rejections() {
    let min = HEADER_LEN + ENC_LEN + TAG_LEN;
    let cases: [(&str, Vec<u8>, Error); 10] = [
        ("empty", vec![], Error::BadLength),
        ("one byte", vec![0x01], Error::BadLength),
        ("header only", vec![0x01, 0x01], Error::BadLength),
        ("version 0", framed(0x00, 0x01, 64), Error::BadVersion),
        ("version 2", framed(0x02, 0x01, 64), Error::BadVersion),
        ("suite 0", framed(0x01, 0x00, 64), Error::BadSuite),
        ("suite 3", framed(0x01, 0x03, 64), Error::BadSuite),
        ("suite 0x80", framed(0x01, 0x80, 64), Error::BadSuite),
        (
            "one byte short",
            framed(0x01, 0x01, min - 1 - HEADER_LEN),
            Error::BadLength,
        ),
        (
            "bad version before bad suite",
            framed(0x00, 0x00, 64),
            Error::BadVersion,
        ),
    ];

    for (name, bytes, expected) in cases {
        assert_eq!(Envelope::parse(&bytes).unwrap_err(), expected, "{name}");
    }
}

/// `open` must fail with `Crypto`, and `open_inout` must fail the same way and
/// leave its output buffer zeroed (sized exactly, so every byte is covered).
fn assert_crypto(name: &str, info: &[u8], sk: &PrivateKey, aad: &[u8], bytes: &[u8]) {
    assert_eq!(open(info, sk, bytes, aad), Err(Error::Crypto), "{name}");

    let env = Envelope::parse(bytes).expect("tampered envelope still parses");
    let out_len = env.ct().len() - TAG_LEN;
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
    let sk = PrivateKey::from_seed(&field(ENV, "sk")).unwrap();
    let info = field(ENV, "info");
    let aad = field(ENV, "aad");
    let base = valid_envelope();
    let len = base.len();
    let tag_start = len - TAG_LEN;

    let mut version = base.clone();
    version[0] ^= 0x01;
    assert_eq!(
        open(&info, &sk, &version, &aad),
        Err(Error::BadVersion),
        "version"
    );

    let mut suite = base.clone();
    suite[1] ^= 0x01;
    assert_eq!(
        open(&info, &sk, &suite, &aad),
        Err(Error::BadSuite),
        "suite"
    );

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
            assert_crypto(&format!("{region} {which}"), &info, &sk, &aad, &bytes);
        }
    }

    // every truncation: BadLength until the envelope parses, Crypto after.
    for cut in (HEADER_LEN + 1)..len {
        let bytes = &base[..cut];
        if cut < min {
            assert_eq!(
                open(&info, &sk, bytes, &aad),
                Err(Error::BadLength),
                "truncated to {cut}"
            );
            let mut out = Vec::new();
            let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
            assert_eq!(
                open_inout(&info, &sk, bytes, &aad, &mut aad_buf, &mut out),
                Err(Error::BadLength),
                "truncated to {cut} (inout)"
            );
        } else {
            assert_crypto(&format!("truncated to {cut}"), &info, &sk, &aad, bytes);
        }
    }

    let mut appended = base.clone();
    appended.push(0x00);
    assert_crypto("appended", &info, &sk, &aad, &appended);
}

#[test]
fn parse_boundary_table() {
    let min = HEADER_LEN + ENC_LEN + TAG_LEN;

    // at the minimum the ciphertext is only the tag; one more byte is a
    // one-byte ciphertext body before the tag.
    for (name, len, ct_len) in [("min", min, TAG_LEN), ("min + 1", min + 1, TAG_LEN + 1)] {
        let bytes = framed(0x01, 0x01, len - HEADER_LEN);
        let env = Envelope::parse(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(env.ct().len(), ct_len, "{name}");
        assert_eq!(env.enc().len(), ENC_LEN, "{name}");
    }

    let cases: [(&str, Vec<u8>, Error); 5] = [
        ("header only", framed(0x01, 0x01, 0), Error::BadLength),
        (
            "min - 1",
            framed(0x01, 0x01, min - 1 - HEADER_LEN),
            Error::BadLength,
        ),
        (
            "bad version wins over bad suite",
            framed(0x00, 0x00, 64),
            Error::BadVersion,
        ),
        (
            "bad version wins over good suite",
            framed(0x00, 0x01, 64),
            Error::BadVersion,
        ),
        (
            "good version, bad suite",
            framed(0x01, 0x00, 64),
            Error::BadSuite,
        ),
    ];
    for (name, bytes, expected) in cases {
        assert_eq!(Envelope::parse(&bytes).unwrap_err(), expected, "{name}");
    }
}

#[test]
fn exhaustive_small_inputs_match_model() {
    // spec precedence: short, then version, then suite, then length. every
    // known-suite case here is still below the minimum, so it lands on the
    // final length check.
    fn model(data: &[u8]) -> Error {
        match data.len() {
            0..=1 => Error::BadLength,
            _ if data[0] != VERSION => Error::BadVersion,
            _ => match data[1] {
                SUITE => Error::BadLength,
                #[cfg(feature = "hybrid-inout")]
                2 => Error::BadLength,
                _ => Error::BadSuite,
            },
        }
    }

    let alphabet = [0u8, 1, 2, 255];
    let mut all: Vec<Vec<u8>> = vec![Vec::new()];
    let mut frontier: Vec<Vec<u8>> = vec![Vec::new()];
    for _ in 0..3 {
        let mut next = Vec::new();
        for prefix in &frontier {
            for &b in &alphabet {
                let mut bytes = prefix.clone();
                bytes.push(b);
                next.push(bytes);
            }
        }
        all.extend(next.iter().cloned());
        frontier = next;
    }
    assert_eq!(all.len(), 85);
    for bytes in &all {
        assert_eq!(
            Envelope::parse(bytes).unwrap_err(),
            model(bytes),
            "{bytes:?}"
        );
    }
}

// `[VERSION, suite]` then zeros, truncated or extended to `len`.
fn assert_boundary_sweep(suite: u8, enc_len: usize, name: &str, kind: SuiteKind) {
    let min = HEADER_LEN + enc_len + TAG_LEN;
    for len in 0..=(min + 2) {
        let mut bytes = vec![0u8; len];
        if len > 0 {
            bytes[0] = VERSION;
        }
        if len > 1 {
            bytes[1] = suite;
        }
        let parsed = Envelope::parse(&bytes);
        if len < min {
            assert_eq!(
                parsed.unwrap_err(),
                Error::BadLength,
                "suite {suite} len {len}"
            );
            continue;
        }
        let env = parsed.unwrap_or_else(|e| panic!("suite {suite} len {len}: {e:?}"));
        let meta = env.metadata();
        let ct_len = len - HEADER_LEN - enc_len;
        assert_eq!(meta.version, VERSION, "suite {suite} len {len}");
        assert_eq!(meta.suite, suite, "suite {suite} len {len}");
        assert_eq!(meta.total, len, "suite {suite} len {len}");
        assert_eq!(
            meta.overhead,
            HEADER_LEN + enc_len + TAG_LEN,
            "suite {suite} len {len}"
        );
        assert_eq!(meta.ct_len, ct_len, "suite {suite} len {len}");
        assert_eq!(meta.ciphertext_len, meta.ct_len, "suite {suite} len {len}");
        assert_eq!(
            meta.payload_len,
            meta.ct_len - TAG_LEN,
            "suite {suite} len {len}"
        );
        assert_eq!(meta.header_len, HEADER_LEN, "suite {suite} len {len}");
        assert_eq!(meta.enc_len, enc_len, "suite {suite} len {len}");
        assert_eq!(meta.min_padding, 0, "suite {suite} len {len}");
        assert_eq!(meta.max_padding, 0, "suite {suite} len {len}");
        assert_eq!(meta.suite_name(), name, "suite {suite} len {len}");
        assert_eq!(meta.suite_kind(), kind, "suite {suite} len {len}");
        assert_eq!(env.suite_kind(), kind, "suite {suite} len {len}");
        assert_eq!(
            env.enc(),
            &bytes[HEADER_LEN..HEADER_LEN + enc_len],
            "suite {suite} len {len}"
        );
        assert_eq!(
            env.ct(),
            &bytes[HEADER_LEN + enc_len..],
            "suite {suite} len {len}"
        );
    }
}

#[test]
fn parse_boundary_sweep_matches_model() {
    assert_boundary_sweep(SUITE, ENC_LEN, "mlkem768", SuiteKind::MlKem768);
    #[cfg(feature = "hybrid")]
    assert_boundary_sweep(hybrid::SUITE, hybrid::ENC_LEN, "xwing", SuiteKind::XWing);
}

#[test]
fn psk_min_length_boundaries() {
    let sk = PrivateKey::from_seed(&field(ENV, "sk")).unwrap();
    let pk = PublicKey::from_bytes(&field(ENV, "pk")).unwrap();
    let inf = field(ENV, "info");
    let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
    let env = seal_psk(&inf, &pk, &psk, b"payload", b"").unwrap();
    let min = HEADER_LEN + ENC_LEN + TAG_LEN;

    // every length around the minimum: BadLength below it, Crypto once the
    // envelope parses (the ciphertext is then too short to authenticate).
    for cut in 0..=min + 1 {
        let expected = if cut < min {
            Error::BadLength
        } else {
            Error::Crypto
        };
        assert_eq!(
            open_psk(&inf, &sk, &psk, &env[..cut], b""),
            Err(expected),
            "psk cut {cut}"
        );
    }

    // the untruncated envelope opens, so the sweep above is about length only.
    assert_eq!(open_psk(&inf, &sk, &psk, &env, b"").unwrap(), b"payload");
}

#[test]
fn psk_info_at_u16_max() {
    let sk = PrivateKey::from_seed(&field(ENV, "sk")).unwrap();
    let pk = PublicKey::from_bytes(&field(ENV, "pk")).unwrap();
    let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
    let prefix = b"app";

    // the info string is u16 length-prefixed, so exactly u16::MAX bytes is the cap.
    let context = vec![0u8; u16::MAX as usize - 2 - prefix.len()];
    let inf = info(prefix, &context).unwrap();
    assert_eq!(inf.len(), u16::MAX as usize);

    let env = seal_psk(&inf, &pk, &psk, b"secret", b"").unwrap();
    assert_eq!(open_psk(&inf, &sk, &psk, &env, b"").unwrap(), b"secret");

    // one byte past the cap is rejected on the psk path too.
    let long = vec![0u8; u16::MAX as usize + 1];
    assert_eq!(open_psk(&long, &sk, &psk, &env, b""), Err(Error::BadLength));
}

#[test]
fn open_rejects_shorter_than_header() {
    let sk = PrivateKey::from_seed(&field(ENV, "sk")).unwrap();
    let info = field(ENV, "info");
    for bytes in [&[][..], &[0x01][..], &[0x01, 0x01][..]] {
        assert_eq!(open(&info, &sk, bytes, b""), Err(Error::BadLength));
    }
}

#[test]
fn open_inout_rejects_short_output() {
    let sk = PrivateKey::from_seed(&field(ENV, "sk")).unwrap();
    let info = field(ENV, "info");
    let aad = field(ENV, "aad");
    let bytes = valid_envelope();
    let need = Envelope::parse(&bytes).unwrap().ct().len() - TAG_LEN;

    // one short: rejected before fill_aad or hpke, so the sentinel buffer is
    // untouched.
    let mut out = vec![0xa5u8; need - 1];
    let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
    assert_eq!(
        open_inout(&info, &sk, &bytes, &aad, &mut aad_buf, &mut out),
        Err(Error::BadLength)
    );
    assert!(out.iter().all(|&b| b == 0xa5), "short output was written");

    // exact size succeeds, so the failure above is the length check.
    let mut out = vec![0u8; need];
    let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
    assert_eq!(
        open_inout(&info, &sk, &bytes, &aad, &mut aad_buf, &mut out),
        Ok(need)
    );
}

#[test]
fn key_negatives() {
    assert_eq!(PublicKey::from_bytes(&[]), Err(Error::BadLength));
    assert_eq!(
        PublicKey::from_bytes(&[0u8; PUBLIC_LEN - 1]),
        Err(Error::BadLength)
    );
    assert_eq!(
        PublicKey::from_bytes(&[0u8; PUBLIC_LEN + 1]),
        Err(Error::BadLength)
    );
    assert_eq!(
        PublicKey::from_bytes(&[0xff; PUBLIC_LEN]),
        Err(Error::BadKey)
    );

    for len in [0usize, 63, 65] {
        assert_eq!(
            PrivateKey::from_seed(&vec![0u8; len]).err(),
            Some(Error::BadLength),
            "seed len {len}"
        );
    }

    assert_eq!(KeyPair::from_ikm(&[0u8; 31]).err(), Some(Error::BadLength));
}

#[cfg(feature = "hybrid")]
#[test]
fn hybrid_negatives() {
    let data = include_str!("data/hybrid.txt");
    let env = field(data, "ENV");
    let info = field(data, "INFO");
    let sk = hybrid::PrivateKey::from_seed(&field(data, "SK")).unwrap();

    let parsed = Envelope::parse(&env).expect("suite-2 envelope parses");
    assert_eq!(parsed.suite(), hybrid::SUITE);

    let mut bad = env.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert_eq!(
        hybrid::open(&info, &sk, &bad, b""),
        Err(Error::Crypto),
        "flipped tag"
    );

    let base_sk = PrivateKey::from_seed(&field(ENV, "sk")).unwrap();
    assert_eq!(
        open(&info, &base_sk, &env, b""),
        Err(Error::BadSuite),
        "base open on suite 2"
    );

    let suite1 = valid_envelope();
    let suite1_info = field(ENV, "info");
    assert_eq!(
        hybrid::open(&suite1_info, &sk, &suite1, b""),
        Err(Error::BadSuite),
        "hybrid open on suite 1"
    );
}
