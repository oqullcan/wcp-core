use hpke_rs::{Hpke, HpkePrivateKey, Mode, hpke_types::*};
use hpke_rs_libcrux::HpkeLibcrux;
use wcp_core::{KeyPair, info_into, open_inout, seal_inout_with_rng};

struct TestRng {
    state: u8,
}

impl TestRng {
    fn new() -> Self {
        Self { state: 7 }
    }
}

impl wcp_core::rand_core::TryRng for TestRng {
    type Error = core::convert::Infallible;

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
            self.state = self.state.wrapping_mul(31).wrapping_add(17);
            *b = self.state;
        }
        Ok(())
    }
}

impl wcp_core::rand_core::TryCryptoRng for TestRng {}

#[test]
fn hpke_rs_opens_our_envelope() {
    let kp = KeyPair::from_ikm(&[0x21; 32]).unwrap();
    let mut info_buf = [0u8; 32];
    let ilen = info_into(&mut info_buf, b"app", b"ctx").unwrap();
    let info = &info_buf[..ilen];

    let pt = b"hello";
    let mut aad_buf = [0u8; 5];
    let mut env = [0u8; 2 + 1088 + 5 + 16];
    let mut rng = TestRng::new();
    let n = seal_inout_with_rng(
        info,
        kp.public(),
        pt,
        b"aad",
        &mut aad_buf,
        &mut env,
        &mut rng,
    )
    .unwrap();

    let hpke = Hpke::<HpkeLibcrux>::new(
        Mode::Base,
        KemAlgorithm::MlKem768,
        KdfAlgorithm::Shake128,
        AeadAlgorithm::Aes128Gcm,
    );

    let sk = HpkePrivateKey::from(kp.private().as_seed().to_vec());
    let mut full_aad = vec![1u8, 1];
    full_aad.extend_from_slice(b"aad");
    let out = hpke
        .open(
            &env[2..2 + 1088],
            &sk,
            info,
            &full_aad,
            &env[2 + 1088..n],
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(&out[..], pt);

    let mut out_buf = [0u8; 5];
    let mut aad_buf2 = [0u8; 5];
    let m = open_inout(
        info,
        kp.private(),
        &env[..n],
        b"aad",
        &mut aad_buf2,
        &mut out_buf,
    )
    .unwrap();
    assert_eq!(&out_buf[..m], pt);
}
