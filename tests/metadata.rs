#![cfg(feature = "std")]

use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{
    ENC_LEN, Envelope, Error, HEADER_LEN, KeyPair, SUITE, TAG_LEN, VERSION,
    env::{open_inout_slice, seal_inout_slice},
    info, open_inout, seal,
};

struct Fixed {
    bytes: [u8; 32],
    pos: usize,
}

impl Fixed {
    fn new(bytes: [u8; 32]) -> Self {
        Self { bytes, pos: 0 }
    }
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

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for b in dest {
            *b = self.bytes[self.pos % self.bytes.len()];
            self.pos += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

#[test]
fn base_metadata() {
    let keys = KeyPair::from_ikm(&[0x11; 32]).unwrap();
    let inf = info(b"app", b"meta").unwrap();
    let pt = b"payload";
    let bytes = seal(&inf, keys.public(), pt, b"aad").unwrap();

    let meta = Envelope::parse(&bytes).unwrap().metadata();

    assert_eq!(meta.version, VERSION);
    assert_eq!(meta.suite, SUITE);
    assert_eq!(meta.enc_len, ENC_LEN);
    assert_eq!(meta.ct_len, pt.len() + TAG_LEN);
    assert_eq!(meta.payload_len, pt.len());
    assert_eq!(meta.overhead, HEADER_LEN + ENC_LEN + TAG_LEN);
    assert_eq!(meta.total, HEADER_LEN + ENC_LEN + pt.len() + TAG_LEN);
    assert_eq!(meta.total, bytes.len());

    // the documented formulas hold for every field.
    assert_eq!(meta.payload_len, meta.ct_len - TAG_LEN);
    assert_eq!(meta.overhead, HEADER_LEN + meta.enc_len + TAG_LEN);
    assert_eq!(meta.total, HEADER_LEN + meta.enc_len + meta.ct_len);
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
    assert_eq!(meta.enc_len, HYBRID_ENC_LEN);
    assert_eq!(meta.ct_len, pt.len() + TAG_LEN);
    assert_eq!(meta.payload_len, pt.len());
    assert_eq!(meta.overhead, HEADER_LEN + HYBRID_ENC_LEN + TAG_LEN);
    assert_eq!(meta.total, HEADER_LEN + HYBRID_ENC_LEN + pt.len() + TAG_LEN);
    assert_eq!(meta.total, bytes.len());
}

#[test]
fn truncated_has_no_metadata() {
    let keys = KeyPair::from_ikm(&[0x33; 32]).unwrap();
    let inf = info(b"app", b"trunc").unwrap();
    let bytes = seal(&inf, keys.public(), b"payload", b"").unwrap();

    // one byte short of the smallest envelope.
    assert!(Envelope::parse(&bytes[..HEADER_LEN + ENC_LEN + TAG_LEN - 1]).is_err());
    // no room for the header.
    assert!(Envelope::parse(&bytes[..HEADER_LEN - 1]).is_err());
    assert!(Envelope::parse(&bytes[..10]).is_err());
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
    let mut rng = Fixed::new([0x55; 32]);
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
    let mut rng = Fixed::new([0x77; 32]);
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
