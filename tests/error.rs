#![cfg(feature = "std")]

use std::collections::BTreeSet;

use wcp_core::{
    ENC_LEN, Error, HEADER_LEN, KeyPair, Psk, TAG_LEN, info, open, open_inout, open_psk, seal,
    seal_psk,
};

#[test]
fn codes_are_unique_and_authentication_is_conservative() {
    let cases = [
        (Error::BadVersion, "bad_version", false),
        (Error::BadSuite, "bad_suite", false),
        (Error::BadLength, "bad_length", false),
        (Error::TooLarge, "too_large", false),
        (Error::BadKey, "bad_key", false),
        (Error::BadArmor, "bad_armor", false),
        (Error::BadPsk, "bad_psk", false),
        (Error::BadSignature, "bad_signature", true),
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

#[test]
fn multi_key_and_psk_have_no_oracle() {
    let a = KeyPair::from_ikm(&[0x11; 32]).unwrap();
    let b = KeyPair::from_ikm(&[0x22; 32]).unwrap();
    let inf = info(b"app", b"ctx").unwrap();
    let env = seal(&inf, a.public(), b"payload", b"").unwrap();

    // an unrelated key is indistinguishable from a tampered envelope.
    check("wrong key", &b, &inf, &env, Error::Crypto);

    // a ciphertext shorter than the tag is a length error before any key use.
    let short = &env[..HEADER_LEN + ENC_LEN + TAG_LEN - 1];
    check("short ct right key", &a, &inf, short, Error::BadLength);
    check("short ct wrong key", &b, &inf, short, Error::BadLength);

    let psk_a = Psk::new(&[0x43; 32], b"device-1").unwrap();
    let psk_b = Psk::new(&[0x44; 32], b"device-1").unwrap();
    let psk_id = Psk::new(&[0x43; 32], b"device-2").unwrap();
    let psk_env = seal_psk(&inf, a.public(), &psk_a, b"payload", b"").unwrap();

    // a wrong psk key or id collapses to the same crypto error.
    assert_eq!(
        open_psk(&inf, a.private(), &psk_b, &psk_env, b""),
        Err(Error::Crypto),
        "wrong psk key"
    );
    assert_eq!(
        open_psk(&inf, a.private(), &psk_id, &psk_env, b""),
        Err(Error::Crypto),
        "wrong psk id"
    );

    // short ciphertext stays a length error under the right or wrong key.
    assert_eq!(
        open_psk(&inf, a.private(), &psk_a, short, b""),
        Err(Error::BadLength),
        "short psk ct right key"
    );
    assert_eq!(
        open_psk(&inf, b.private(), &psk_a, short, b""),
        Err(Error::BadLength),
        "short psk ct wrong key"
    );

    // the matching psk opens, so the failures above are key/psk mismatch.
    assert_eq!(
        open_psk(&inf, a.private(), &psk_a, &psk_env, b"").unwrap(),
        b"payload"
    );
}
