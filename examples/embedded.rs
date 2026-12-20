//! fixed-buffer example for embedded-style callers.

use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{ENC_LEN, HEADER_LEN, KeyPair, TAG_LEN, info_into, open_inout, seal_inout_with_rng};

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

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for b in dest {
            *b = self.bytes[self.pos % self.bytes.len()];
            self.pos += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

fn main() {
    // demo only: fixed ikm, never use this for real keys.
    let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();

    let mut info_buf = [0u8; 32];
    let ilen = info_into(&mut info_buf, b"embedded", b"record-1").unwrap();

    const PT: &[u8] = b"fixed-buffer payload";
    let aad: &[u8] = b"version=1";
    let mut aad_buf = [0u8; HEADER_LEN + 9];
    let mut env_buf = [0u8; HEADER_LEN + ENC_LEN + PT.len() + TAG_LEN];
    let mut rng = Fixed {
        bytes: [0x42; 32],
        pos: 0,
    };

    let n = seal_inout_with_rng(
        &info_buf[..ilen],
        keys.public(),
        PT,
        aad,
        &mut aad_buf,
        &mut env_buf,
        &mut rng,
    )
    .unwrap();

    let mut out = [0u8; PT.len()];
    let mut aad_buf2 = [0u8; HEADER_LEN + 9];
    let m = open_inout(
        &info_buf[..ilen],
        keys.private(),
        &env_buf[..n],
        aad,
        &mut aad_buf2,
        &mut out,
    )
    .unwrap();

    assert_eq!(&out[..m], PT);
    println!("embedded fixed-buffer example ok");
}
