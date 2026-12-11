#![cfg(not(feature = "alloc"))]

use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{
    ENC_LEN, Envelope, Error, HEADER_LEN, KeyPair, PrivateKey, PublicKey, TAG_LEN, export,
    info_into, open_inout, seal_inout_with_rng,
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
fn no_alloc_roundtrip() {
    let kp = KeyPair::from_ikm(&[0x31; 32]).unwrap();
    let mut info_buf = [0u8; 32];
    let ilen = info_into(&mut info_buf, b"app", b"ctx").unwrap();
    let inf = &info_buf[..ilen];

    let pt = b"payload";
    let mut aad_buf = [0u8; 2];
    let mut env = [0u8; HEADER_LEN + ENC_LEN + 7 + TAG_LEN];
    let mut rng = Fixed {
        bytes: [0x41; 32],
        pos: 0,
    };

    let n =
        seal_inout_with_rng(inf, kp.public(), pt, b"", &mut aad_buf, &mut env, &mut rng).unwrap();

    let parsed = Envelope::parse(&env[..n]).unwrap();
    assert_eq!(parsed.enc().len(), ENC_LEN);

    let mut out = [0u8; 7];
    let mut aad_buf2 = [0u8; 2];
    let m = open_inout(inf, kp.private(), &env[..n], b"", &mut aad_buf2, &mut out).unwrap();
    assert_eq!(&out[..m], pt);

    let mut secret = [0u8; 32];
    export(inf, kp.private(), &env[..n], b"ctx", &mut secret).unwrap();
}

#[cfg(feature = "hybrid-inout")]
#[test]
fn no_alloc_hybrid_roundtrip() {
    use wcp_core::hybrid::{
        ENC_LEN as HYBRID_ENC_LEN, KeyPair as HybridKeyPair, open_inout as hybrid_open,
        seal_inout_with_rng as hybrid_seal,
    };

    let kp = HybridKeyPair::from_ikm(&[0x32; 32]).unwrap();
    let pt = b"payload";
    let mut aad_buf = [0u8; 2];
    let mut env = [0u8; HEADER_LEN + HYBRID_ENC_LEN + 7 + TAG_LEN];
    let mut rng = Fixed {
        bytes: [0x42; 32],
        pos: 0,
    };
    let n = hybrid_seal(
        b"info",
        kp.public(),
        pt,
        b"",
        &mut aad_buf,
        &mut env,
        &mut rng,
    )
    .unwrap();

    let mut out = [0u8; 7];
    let mut aad_buf = [0u8; 2];
    let m = hybrid_open(
        b"info",
        kp.private(),
        &env[..n],
        b"",
        &mut aad_buf,
        &mut out,
    )
    .unwrap();
    assert_eq!(&out[..m], pt);

    env[n - 1] ^= 1;
    let mut aad_buf = [0u8; 2];
    assert_eq!(
        hybrid_open(
            b"info",
            kp.private(),
            &env[..n],
            b"",
            &mut aad_buf,
            &mut out
        ),
        Err(Error::Crypto)
    );
}

#[test]
fn no_alloc_errors() {
    assert_eq!(PublicKey::from_bytes(&[0; 5]), Err(Error::BadLength));
    assert!(matches!(
        PrivateKey::from_seed(&[0; 5]),
        Err(Error::BadLength)
    ));
    assert_eq!(Envelope::parse(&[1, 1]), Err(Error::BadLength));

    let mut bytes = [0u8; 2 + ENC_LEN + TAG_LEN];
    bytes[0] = 9;
    bytes[1] = 1;
    assert_eq!(Envelope::parse(&bytes), Err(Error::BadVersion));

    bytes[0] = 1;
    bytes[1] = 9;
    assert_eq!(Envelope::parse(&bytes), Err(Error::BadSuite));
}
