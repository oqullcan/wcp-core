#![cfg(feature = "std")]

#[allow(dead_code)]
mod support;

use support::rng::Fixed;
use wcp_core::{
    ENC_LEN, Envelope, Error, HEADER_LEN, KeyPair, Psk, SUITE, TAG_LEN, VERSION,
    env::{open_inout_slice, seal_inout_slice},
    info, open_exact, open_inout, open_psk_exact, seal, seal_psk,
};

#[test]
fn base_metadata() {
    let keys = KeyPair::from_ikm(&[0x11; 32]).unwrap();
    let inf = info(b"app", b"meta").unwrap();
    let pt = b"payload";
    let bytes = seal(&inf, keys.public(), pt, b"aad").unwrap();

    let meta = Envelope::parse(&bytes).unwrap().metadata();

    assert_eq!(meta.version, VERSION);
    assert_eq!(meta.suite, SUITE);
    assert_eq!(meta.header_len, HEADER_LEN);
    assert_eq!(meta.enc_len, ENC_LEN);
    assert_eq!(meta.ct_len, pt.len() + TAG_LEN);
    assert_eq!(meta.ciphertext_len, meta.ct_len);
    assert_eq!(meta.payload_len, pt.len());
    assert_eq!(meta.overhead, HEADER_LEN + ENC_LEN + TAG_LEN);
    assert_eq!(meta.total, HEADER_LEN + ENC_LEN + pt.len() + TAG_LEN);
    assert_eq!(meta.total, bytes.len());
    assert_eq!(meta.min_padding, 0);
    assert_eq!(meta.max_padding, 0);

    // the documented formulas hold for every field.
    assert_eq!(meta.payload_len, meta.ct_len - TAG_LEN);
    assert_eq!(meta.overhead, HEADER_LEN + meta.enc_len + TAG_LEN);
    assert_eq!(meta.total, HEADER_LEN + meta.enc_len + meta.ct_len);
    assert_eq!(
        meta.header_len + meta.enc_len + meta.ciphertext_len,
        meta.total
    );
    assert_eq!(meta.overhead + meta.payload_len, meta.total);
    assert_eq!(meta.suite_name(), "mlkem768");
}

#[cfg(feature = "hybrid")]
#[test]
fn hybrid_metadata() {
    use wcp_core::hybrid::{
        ENC_LEN as HYBRID_ENC_LEN, KeyPair as HybridKeyPair, SUITE as HYBRID_SUITE,
        seal as hybrid_seal,
    };

    let keys = HybridKeyPair::from_ikm(&[0x22; 32]).unwrap();
    let inf = info(b"app", b"hybrid-meta").unwrap();
    let pt = b"payload";
    let bytes = hybrid_seal(&inf, keys.public(), pt, b"aad").unwrap();

    let meta = Envelope::parse(&bytes).unwrap().metadata();

    assert_eq!(meta.version, VERSION);
    assert_eq!(meta.suite, HYBRID_SUITE);
    assert_eq!(meta.header_len, HEADER_LEN);
    assert_eq!(meta.enc_len, HYBRID_ENC_LEN);
    assert_eq!(meta.ct_len, pt.len() + TAG_LEN);
    assert_eq!(meta.ciphertext_len, meta.ct_len);
    assert_eq!(meta.payload_len, pt.len());
    assert_eq!(meta.overhead, HEADER_LEN + HYBRID_ENC_LEN + TAG_LEN);
    assert_eq!(meta.total, HEADER_LEN + HYBRID_ENC_LEN + pt.len() + TAG_LEN);
    assert_eq!(meta.total, bytes.len());
    assert_eq!(meta.min_padding, 0);
    assert_eq!(meta.max_padding, 0);
    assert_eq!(meta.suite_name(), "xwing");
    assert_eq!(
        meta.header_len + meta.enc_len + meta.ciphertext_len,
        meta.total
    );
}

#[test]
fn truncated_has_no_metadata() {
    let keys = KeyPair::from_ikm(&[0x33; 32]).unwrap();
    let inf = info(b"app", b"trunc").unwrap();
    let bytes = seal(&inf, keys.public(), b"payload", b"").unwrap();

    // one byte short of the smallest envelope.
    assert_eq!(
        Envelope::parse(&bytes[..HEADER_LEN + ENC_LEN + TAG_LEN - 1]),
        Err(Error::BadLength)
    );
    // no room for the header.
    assert_eq!(
        Envelope::parse(&bytes[..HEADER_LEN - 1]),
        Err(Error::BadLength)
    );
    assert_eq!(Envelope::parse(&bytes[..10]), Err(Error::BadLength));
    // the full envelope still parses.
    assert!(Envelope::parse(&bytes).is_ok());
}

#[test]
fn slice_roundtrip() {
    let keys = KeyPair::from_ikm(&[0x44; 32]).unwrap();
    let inf = info(b"app", b"slice").unwrap();
    let pt = b"hello slice";

    let mut aad_buf = [0u8; HEADER_LEN + 3];
    let mut env = vec![0u8; HEADER_LEN + ENC_LEN + pt.len() + TAG_LEN];
    let env_len = env.len();
    let mut rng = Fixed::new(vec![0x55; 32]);
    let sealed = seal_inout_slice(
        &inf,
        keys.public(),
        pt,
        b"aad",
        &mut aad_buf,
        &mut env,
        &mut rng,
    )
    .unwrap();
    assert_eq!(sealed.len(), env_len);

    let mut out = vec![0u8; pt.len()];
    let mut aad_buf = [0u8; HEADER_LEN + 3];
    let n = open_inout(&inf, keys.private(), sealed, b"aad", &mut aad_buf, &mut out).unwrap();
    assert_eq!(n, pt.len());
    assert_eq!(&out[..n], pt);

    let mut out = vec![0u8; pt.len()];
    let mut aad_buf = [0u8; HEADER_LEN + 3];
    let opened =
        open_inout_slice(&inf, keys.private(), sealed, b"aad", &mut aad_buf, &mut out).unwrap();
    assert_eq!(opened, pt);
    assert_eq!(opened.len(), n);
}

#[test]
fn tampered_tag_slice_err() {
    let keys = KeyPair::from_ikm(&[0x66; 32]).unwrap();
    let inf = info(b"app", b"tamper").unwrap();
    let pt = b"secret";

    let mut aad_buf = [0u8; HEADER_LEN];
    let mut env = vec![0u8; HEADER_LEN + ENC_LEN + pt.len() + TAG_LEN];
    let mut rng = Fixed::new(vec![0x77; 32]);
    let sealed = seal_inout_slice(
        &inf,
        keys.public(),
        pt,
        b"",
        &mut aad_buf,
        &mut env,
        &mut rng,
    )
    .unwrap();

    let mut tampered = sealed.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;

    let mut out = vec![0u8; pt.len()];
    let mut aad_buf = [0u8; HEADER_LEN];
    assert_eq!(
        open_inout_slice(&inf, keys.private(), &tampered, b"", &mut aad_buf, &mut out),
        Err(Error::Crypto)
    );
}

#[test]
fn open_exact_accepts_only_the_exact_size() {
    let keys = KeyPair::from_ikm(&[0x88; 32]).unwrap();
    let inf = info(b"app", b"exact").unwrap();
    let bytes = seal(&inf, keys.public(), b"payload", b"").unwrap();

    assert_eq!(
        open_exact(&inf, keys.private(), &bytes, b"", 7).unwrap(),
        b"payload"
    );
    // one short and one long are both rejected with the same error.
    assert_eq!(
        open_exact(&inf, keys.private(), &bytes, b"", 6),
        Err(Error::BadLength)
    );
    assert_eq!(
        open_exact(&inf, keys.private(), &bytes, b"", 8),
        Err(Error::BadLength)
    );
}

#[test]
fn open_exact_empty_payload() {
    let keys = KeyPair::from_ikm(&[0x99; 32]).unwrap();
    let inf = info(b"app", b"empty").unwrap();
    let bytes = seal(&inf, keys.public(), b"", b"").unwrap();

    assert_eq!(
        open_exact(&inf, keys.private(), &bytes, b"", 0).unwrap(),
        b""
    );
    assert_eq!(
        open_exact(&inf, keys.private(), &bytes, b"", 1),
        Err(Error::BadLength)
    );
}

#[test]
fn open_psk_exact_accepts_only_the_exact_size() {
    let keys = KeyPair::from_ikm(&[0xaa; 32]).unwrap();
    let psk = Psk::new(&[0xbb; 32], b"device-1").unwrap();
    let inf = info(b"app", b"psk-exact").unwrap();
    let bytes = seal_psk(&inf, keys.public(), &psk, b"secret", b"").unwrap();

    assert_eq!(
        open_psk_exact(&inf, keys.private(), &psk, &bytes, b"", 6).unwrap(),
        b"secret"
    );
    assert_eq!(
        open_psk_exact(&inf, keys.private(), &psk, &bytes, b"", 5),
        Err(Error::BadLength)
    );
    assert_eq!(
        open_psk_exact(&inf, keys.private(), &psk, &bytes, b"", 7),
        Err(Error::BadLength)
    );
}
