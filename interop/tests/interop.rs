use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode, hpke_types::*};
use hpke_rs_libcrux::HpkeLibcrux;
use wcp_core::{
    ENC_LEN, HEADER_LEN, KeyPair, TAG_LEN, hybrid, info_into, open_inout, seal_inout_with_rng,
};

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

#[test]
fn hpke_rs_and_wcp_core_agree_on_xwing_envelopes() {
    let kp = hybrid::KeyPair::from_ikm(&[0x21; 32]).unwrap();
    let mut info_buf = [0u8; 32];
    let ilen = info_into(&mut info_buf, b"app", b"ctx").unwrap();
    let info = &info_buf[..ilen];

    let pt = b"hello";
    let hpke = Hpke::<HpkeLibcrux>::new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::Shake128,
        AeadAlgorithm::Aes128Gcm,
    );
    let sk = HpkePrivateKey::from(kp.private().as_seed().to_vec());
    // the header is bound into the aad ahead of the caller aad.
    let mut full_aad = vec![1u8, hybrid::SUITE];
    full_aad.extend_from_slice(b"aad");

    // wcp-core seals, hpke-rs opens.
    let mut aad_buf = [0u8; HEADER_LEN + 3];
    let mut env = [0u8; HEADER_LEN + hybrid::ENC_LEN + 5 + TAG_LEN];
    let mut rng = TestRng::new();
    let n = hybrid::seal_inout_with_rng(
        info,
        kp.public(),
        pt,
        b"aad",
        &mut aad_buf,
        &mut env,
        &mut rng,
    )
    .unwrap();
    let body_start = HEADER_LEN + hybrid::ENC_LEN;
    let out = hpke
        .open(
            &env[HEADER_LEN..body_start],
            &sk,
            info,
            &full_aad,
            &env[body_start..n],
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(&out[..], pt);

    // hpke-rs seals, wcp-core opens.
    let pk = HpkePublicKey::from(kp.public().as_bytes().to_vec());
    let mut hpke_sender = Hpke::<HpkeLibcrux>::new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::Shake128,
        AeadAlgorithm::Aes128Gcm,
    );
    let (enc, ct) = hpke_sender
        .seal(&pk, info, &full_aad, pt, None, None, None)
        .unwrap();
    let mut env = vec![1u8, hybrid::SUITE];
    env.extend_from_slice(&enc);
    env.extend_from_slice(&ct);
    let opened = hybrid::open(info, kp.private(), &env, b"aad").unwrap();
    assert_eq!(&opened[..], pt);
}

/// one mutation applied to a valid envelope.
#[derive(Clone, Copy)]
enum Mutation {
    /// xor `0xff` at this index.
    Flip(usize),
    /// drop the last byte.
    Truncate,
    /// append this byte.
    Append(u8),
}

impl Mutation {
    fn apply(self, env: &[u8]) -> Vec<u8> {
        let mut out = env.to_vec();
        match self {
            Mutation::Flip(i) => out[i] ^= 0xff,
            Mutation::Truncate => {
                out.pop();
            }
            Mutation::Append(b) => out.push(b),
        }
        out
    }
}

#[test]
fn hpke_rs_and_wcp_core_reject_mutated_envelopes() {
    let kp = KeyPair::from_ikm(&[0x21; 32]).unwrap();
    let mut info_buf = [0u8; 32];
    let ilen = info_into(&mut info_buf, b"app", b"ctx").unwrap();
    let info = &info_buf[..ilen];

    let pt = b"hello";
    let mut aad_buf = [0u8; HEADER_LEN + 3];
    let mut env = [0u8; HEADER_LEN + ENC_LEN + 5 + TAG_LEN];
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
    let env = &env[..n];
    let body_start = HEADER_LEN + ENC_LEN;

    let hpke = Hpke::<HpkeLibcrux>::new(
        Mode::Base,
        KemAlgorithm::MlKem768,
        KdfAlgorithm::Shake128,
        AeadAlgorithm::Aes128Gcm,
    );
    let sk = HpkePrivateKey::from(kp.private().as_seed().to_vec());

    // wcp-core opens the envelope as-is.
    let wcp_opens = |bytes: &[u8]| {
        let mut out = [0u8; 5];
        let mut aad = [0u8; HEADER_LEN + 3];
        open_inout(info, kp.private(), bytes, b"aad", &mut aad, &mut out).is_ok()
    };
    // hpke-rs gets the enc/ct from the envelope and, as the header is bound
    // into the aad, the header exactly as received followed by the caller aad.
    let hpke_opens = |bytes: &[u8]| {
        let mut aad = bytes[..HEADER_LEN].to_vec();
        aad.extend_from_slice(b"aad");
        hpke.open(
            &bytes[HEADER_LEN..body_start],
            &sk,
            info,
            &aad,
            &bytes[body_start..],
            None,
            None,
            None,
        )
        .is_ok()
    };

    // both accept the unmutated envelope.
    assert!(wcp_opens(env), "wcp-core rejected the valid envelope");
    assert!(hpke_opens(env), "hpke-rs rejected the valid envelope");

    let mutations = [
        ("version byte", Mutation::Flip(0)),
        ("suite byte", Mutation::Flip(1)),
        ("first enc byte", Mutation::Flip(HEADER_LEN)),
        ("last enc byte", Mutation::Flip(body_start - 1)),
        ("first ciphertext byte", Mutation::Flip(body_start)),
        ("last ciphertext byte", Mutation::Flip(n - TAG_LEN - 1)),
        ("last tag byte", Mutation::Flip(n - 1)),
        ("truncated", Mutation::Truncate),
        ("appended", Mutation::Append(0)),
    ];

    for (name, mutation) in mutations {
        let m = mutation.apply(env);
        assert!(!wcp_opens(&m), "wcp-core accepted a {name} mutation");
        assert!(!hpke_opens(&m), "hpke-rs accepted a {name} mutation");
    }
}
