#![cfg(feature = "std")]

// run the committed envelope vectors through every public api path, so a
// divergence in a secondary path cannot hide behind one happy-path test.

/// read a `key=value` line and hex-decode its value.
fn field(data: &str, key: &str) -> Vec<u8> {
    let prefix = format!("{key}=");
    let line = data
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("missing field {key}"));
    hex::decode(&line[prefix.len()..]).unwrap()
}

#[test]
fn base_vector() {
    use wcp_core::{
        ENC_LEN, Envelope, HEADER_LEN, PrivateKey, SUITE, TAG_LEN, VERSION, export, open,
        open_inout,
    };

    let data = include_str!("data/env.txt");
    let sk = PrivateKey::from_seed(&field(data, "sk")).unwrap();
    let info = field(data, "info");
    let pt = field(data, "pt");
    let aad = field(data, "aad");
    let bytes = field(data, "enc");

    // parse exposes the same header and lengths the wire format promises.
    let env = Envelope::parse(&bytes).unwrap();
    assert_eq!(env.version(), VERSION);
    assert_eq!(env.suite(), SUITE);
    assert_eq!(env.enc().len(), ENC_LEN);
    assert!(env.ct().len() >= TAG_LEN);
    assert_eq!(env.encode(), bytes);

    // allocating open.
    assert_eq!(open(&info, &sk, &bytes, &aad).unwrap(), pt);

    // in-place open returns the plaintext length and writes the plaintext.
    let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
    let mut out = vec![0u8; pt.len()];
    let n = open_inout(&info, &sk, &bytes, &aad, &mut aad_buf, &mut out).unwrap();
    assert_eq!(n, pt.len());
    assert_eq!(&out[..n], pt.as_slice());

    // export is deterministic for a context and changes with it.
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let mut c = [0u8; 32];
    export(&info, &sk, &bytes, b"export", &mut a).unwrap();
    export(&info, &sk, &bytes, b"export", &mut b).unwrap();
    export(&info, &sk, &bytes, b"other", &mut c).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);

    // flipping the last byte (part of the aead tag) must fail both opens.
    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(open(&info, &sk, &tampered, &aad).is_err());

    let mut aad_buf = vec![0u8; HEADER_LEN + aad.len()];
    let mut out = vec![0xaa; pt.len()];
    assert!(open_inout(&info, &sk, &tampered, &aad, &mut aad_buf, &mut out).is_err());
    assert!(out.iter().all(|&byte| byte == 0));
}

#[cfg(feature = "hybrid")]
#[test]
fn hybrid_vector() {
    use wcp_core::{
        Envelope, HEADER_LEN, TAG_LEN,
        hybrid::{ENC_LEN, PrivateKey, SUITE, export, open, open_inout},
    };

    let data = include_str!("data/hybrid.txt");
    let sk = PrivateKey::from_seed(&field(data, "SK")).unwrap();
    let info = field(data, "INFO");
    let bytes = field(data, "ENV");

    // same parse and round-trip checks for the hybrid suite.
    let env = Envelope::parse(&bytes).unwrap();
    assert_eq!(env.suite(), SUITE);
    assert_eq!(env.enc().len(), ENC_LEN);
    assert_eq!(env.encode(), bytes);

    // the vector carries no plaintext, so compare the two open paths.
    let pt = open(&info, &sk, &bytes, b"").unwrap();

    let mut aad_buf = [0u8; HEADER_LEN];
    let mut out = vec![0u8; env.ct().len() - TAG_LEN];
    let n = open_inout(&info, &sk, &bytes, b"", &mut aad_buf, &mut out).unwrap();
    assert_eq!(n, pt.len());
    assert_eq!(&out[..n], pt.as_slice());

    // export is deterministic for a context.
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    export(&info, &sk, &bytes, b"export", &mut a).unwrap();
    export(&info, &sk, &bytes, b"export", &mut b).unwrap();
    assert_eq!(a, b);
}
