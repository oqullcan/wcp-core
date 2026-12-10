#![cfg(feature = "std")]

use std::collections::BTreeSet;

use wcp_core::{ENC_LEN, Error, HEADER_LEN, KeyPair, TAG_LEN, info, open, open_inout, seal};

#[test]
fn codes_are_unique_and_authentication_is_only_crypto() {
    let cases = [
        (Error::BadVersion, "bad_version", false),
        (Error::BadSuite, "bad_suite", false),
        (Error::BadLength, "bad_length", false),
        (Error::TooLarge, "too_large", false),
        (Error::BadKey, "bad_key", false),
        (Error::BadArmor, "bad_armor", false),
        (Error::BadPsk, "bad_psk", false),
        (Error::BadSignature, "bad_signature", false),
        (Error::Crypto, "crypto", true),
    ];

    let mut seen = BTreeSet::new();
    for (err, code, auth) in cases {
        assert_eq!(err.code(), code);
        assert_eq!(err.is_authentication(), auth);
        assert!(seen.insert(code), "duplicate code: {code}");
    }
}

#[test]
fn display_golden() {
    let cases = [
        (Error::BadVersion, "bad version"),
        (Error::BadSuite, "bad suite"),
        (Error::BadLength, "bad length"),
        (Error::TooLarge, "too large"),
        (Error::BadKey, "bad key"),
        (Error::BadArmor, "bad armor"),
        (Error::BadPsk, "bad psk"),
        (Error::BadSignature, "bad signature"),
        (Error::Crypto, "crypto error"),
    ];

    for (err, text) in cases {
        assert_eq!(err.to_string(), text);
    }
}

fn check(name: &str, kp: &KeyPair, inf: &[u8], env: &[u8], expected: Error) {
    assert_eq!(open(inf, kp.private(), env, b""), Err(expected), "{name}");

    let mut aad_buf = [0u8; HEADER_LEN];
    let mut out = [0u8; 64];
    assert_eq!(
        open_inout(inf, kp.private(), env, b"", &mut aad_buf, &mut out),
        Err(expected),
        "{name}"
    );
}

#[test]
fn oracle_invariant() {
    let kp = KeyPair::from_ikm(&[0x42; 32]).unwrap();
    let inf = info(b"app", b"ctx").unwrap();
    let env = seal(&inf, kp.public(), b"payload", b"").unwrap();

    // one flipped byte in enc, ct and tag must always collapse to crypto.
    let regions = [
        ("enc", HEADER_LEN, HEADER_LEN + ENC_LEN),
        ("ct", HEADER_LEN + ENC_LEN, env.len() - TAG_LEN),
        ("tag", env.len() - TAG_LEN, env.len()),
    ];
    for (region, start, end) in regions {
        for (which, at) in [
            ("first", start),
            ("middle", start + (end - start) / 2),
            ("last", end - 1),
        ] {
            let mut t = env.clone();
            t[at] ^= 1;
            check(&format!("{region} {which}"), &kp, &inf, &t, Error::Crypto);
        }
    }

    // structural errors are precise and never crypto.
    let mut v = env.clone();
    v[0] = 2;
    check("version", &kp, &inf, &v, Error::BadVersion);

    let mut v = env.clone();
    v[1] = 3;
    check("suite", &kp, &inf, &v, Error::BadSuite);

    check("short header", &kp, &inf, &env[..10], Error::BadLength);
    check(
        "short body",
        &kp,
        &inf,
        &env[..HEADER_LEN + ENC_LEN],
        Error::BadLength,
    );
}
