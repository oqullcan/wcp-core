#![cfg(feature = "std")]

use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{
    ENC_LEN, Error, HEADER_LEN, KeyPair, TAG_LEN, info_into, open, open_inout, seal,
    seal_inout_with_rng,
};

struct Fixed {
    bytes: Vec<u8>,
    pos: usize,
}

impl Fixed {
    fn new(bytes: Vec<u8>) -> Self {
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
fn roundtrip_and_alloc_interop() {
    let kp = KeyPair::from_ikm(&[0x33; 32]).unwrap();
    let mut info_buf = [0u8; 64];
    let ilen = info_into(&mut info_buf, b"app", b"ctx").unwrap();
    let inf = &info_buf[..ilen];

    let pt = b"payload";
    let mut aad_buf = [0u8; 5];
    let mut env_buf = vec![0u8; HEADER_LEN + ENC_LEN + pt.len() + TAG_LEN];
    let mut rng = Fixed::new(vec![0x44; 32]);

    let n = seal_inout_with_rng(
        inf,
        kp.public(),
        pt,
        b"aad",
        &mut aad_buf,
        &mut env_buf,
        &mut rng,
    )
    .unwrap();
    assert_eq!(n, env_buf.len());

    let mut out = vec![0u8; pt.len()];
    let mut aad_buf2 = [0u8; 5];
    let m = open_inout(
        inf,
        kp.private(),
        &env_buf[..n],
        b"aad",
        &mut aad_buf2,
        &mut out,
    )
    .unwrap();
    assert_eq!(&out[..m], pt);

    let alloc_env = seal(inf, kp.public(), pt, b"aad").unwrap();
    assert_eq!(open(inf, kp.private(), &alloc_env, b"aad").unwrap(), pt);
    assert_eq!(
        open_inout(
            inf,
            kp.private(),
            &alloc_env,
            b"aad",
            &mut aad_buf2,
            &mut out
        )
        .unwrap(),
        pt.len()
    );
    assert_eq!(&out[..pt.len()], pt);
}

#[test]
fn buffer_errors() {
    let kp = KeyPair::from_ikm(&[0x55; 32]).unwrap();
    let inf = [0u8; 2];
    let mut aad_buf = [0u8; 2];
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
            &mut [0u8; 2],
            &mut vec![0u8; 1106],
            &mut rng
        ),
        Err(Error::BadLength)
    );
    assert_eq!(info_into(&mut [0u8; 2], b"a", b"b"), Err(Error::BadLength));
}

#[test]
fn tampered_tag() {
    let kp = KeyPair::from_ikm(&[0x77; 32]).unwrap();
    let inf = [0u8; 2];
    let mut aad_buf = [0u8; 2];
    let mut env_buf = vec![0u8; HEADER_LEN + ENC_LEN + 1 + TAG_LEN];
    let mut rng = Fixed::new(vec![0x88; 32]);

    seal_inout_with_rng(
        &inf,
        kp.public(),
        b"x",
        b"",
        &mut aad_buf,
        &mut env_buf,
        &mut rng,
    )
    .unwrap();
    let last = env_buf.len() - 1;
    env_buf[last] ^= 1;

    let mut out = [0xaau8; 1];
    let mut aad_buf2 = [0u8; 2];
    assert_eq!(
        open_inout(&inf, kp.private(), &env_buf, b"", &mut aad_buf2, &mut out),
        Err(Error::Crypto)
    );
    assert_eq!(out, [0u8; 1]);
}
