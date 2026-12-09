#![cfg(feature = "std")]

use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{
    ENC_LEN, Error, HEADER_LEN, KeyPair, TAG_LEN, info_into, open, open_inout, seal,
    seal_inout_with_rng, seal_with_rng,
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
fn rng_state_controls_uniqueness() {
    let kp = KeyPair::from_ikm(&[0x44; 32]).unwrap();
    let mut info_buf = [0u8; 32];
    let n = info_into(&mut info_buf, b"app", b"rng").unwrap();
    let inf = &info_buf[..n];
    let pt = b"same";

    // two fresh rngs with the same state repeat the envelope
    let stream: Vec<u8> = (0..1000).map(|i| i as u8).collect();
    let mut a = Fixed::new(stream.clone());
    let mut b = Fixed::new(stream);
    let e1 = seal_with_rng(inf, kp.public(), pt, b"", &mut a).unwrap();
    let e2 = seal_with_rng(inf, kp.public(), pt, b"", &mut b).unwrap();
    assert_eq!(e1, e2);

    // the same rng advances, so the next envelope differs
    let e3 = seal_with_rng(inf, kp.public(), pt, b"", &mut a).unwrap();
    assert_ne!(e1, e3);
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

#[test]
fn boundary_lengths() {
    let kp = KeyPair::from_ikm(&[0x33; 32]).unwrap();
    let mut info_buf = [0u8; 64];
    let ilen = info_into(&mut info_buf, b"app", b"ctx").unwrap();
    let inf = &info_buf[..ilen];
    // empty aad keeps the aad buffer at HEADER_LEN.
    let aad = b"";

    let mut cases = 0usize;

    for &len in &[0usize, 1, 15, 16, 17, 64, 1024] {
        let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let exact = HEADER_LEN + ENC_LEN + len + TAG_LEN;

        // seal into exact-1, exact and exact+1.
        let mut sizes = vec![exact, exact + 1];
        if exact > 0 {
            sizes.push(exact - 1);
        }
        for size in sizes {
            let mut aad_buf = [0u8; 2];
            let mut out = vec![0u8; size];
            // fresh rng per seal.
            let mut rng = Fixed::new(vec![0x44; 32]);
            let res =
                seal_inout_with_rng(inf, kp.public(), &pt, aad, &mut aad_buf, &mut out, &mut rng);
            if size < exact {
                assert_eq!(res, Err(Error::BadLength), "seal len={len} size={size}");
            } else {
                assert_eq!(res, Ok(exact), "seal len={len} size={size}");
            }
            cases += 1;
        }

        // seal one exact envelope for the open checks.
        let mut env = vec![0u8; exact];
        let mut aad_buf = [0u8; 2];
        let mut rng = Fixed::new(vec![0x44; 32]);
        let n = seal_inout_with_rng(inf, kp.public(), &pt, aad, &mut aad_buf, &mut env, &mut rng)
            .unwrap();
        assert_eq!(n, exact);

        // open with an exact-size output buffer.
        let mut out = vec![0u8; len];
        let mut aad_buf = [0u8; 2];
        let m = open_inout(inf, kp.private(), &env, aad, &mut aad_buf, &mut out).unwrap();
        assert_eq!(m, len);
        assert_eq!(&out[..m], &pt[..]);
        cases += 1;

        // open with a too-small output buffer.
        if len > 0 {
            let mut small = vec![0u8; len - 1];
            let mut aad_buf = [0u8; 2];
            assert_eq!(
                open_inout(inf, kp.private(), &env, aad, &mut aad_buf, &mut small),
                Err(Error::BadLength)
            );
            cases += 1;
        }

        // a failed open clears the exact output buffer.
        let mut bad = env.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let mut out = vec![0xaau8; len];
        let mut aad_buf = [0u8; 2];
        assert!(open_inout(inf, kp.private(), &bad, aad, &mut aad_buf, &mut out).is_err());
        assert!(out.iter().all(|&b| b == 0), "open len={len} not cleared");
        cases += 1;

        // alloc equivalents.
        let mut rng = Fixed::new(vec![0x44; 32]);
        let env = seal_with_rng(inf, kp.public(), &pt, aad, &mut rng).unwrap();
        assert_eq!(env.len(), exact);
        assert_eq!(open(inf, kp.private(), &env, aad).unwrap(), pt);
        cases += 1;
    }

    // 7 lengths x (3 seal sizes + open + too-small open + failed open + alloc).
    // len 0 has no too-small open, so 7 * 7 - 1.
    assert_eq!(cases, 48);
}
