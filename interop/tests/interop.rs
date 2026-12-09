use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode, hpke_types::*};
use hpke_rs_libcrux::{HpkeLibcrux, HpkeLibcruxPrng};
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

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn vector_text(
    title: &str,
    suite: u8,
    ikm: &[u8],
    prng_seed: [u8; 32],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    sk: &[u8],
    pk: &[u8],
    envelope: &[u8],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {title}, suite 0x{suite:02x}\n"));
    out.push_str("# independent vector: sealed by hpke-rs with the libcrux backend\n");
    out.push_str(&format!("# ikm={}\n", hex(ikm)));
    out.push_str(&format!("# prng_seed={}\n", hex(&prng_seed)));
    out.push_str(&format!("sk={}\n", hex(sk)));
    out.push_str(&format!("pk={}\n", hex(pk)));
    out.push_str(&format!("info={}\n", hex(info)));
    out.push_str(&format!("aad={}\n", hex(aad)));
    out.push_str(&format!("pt={}\n", hex(pt)));
    out.push_str(&format!("enc={}\n", hex(envelope)));
    out
}

/// regenerate `tests/data/kat-base.txt` and `tests/data/kat-hybrid.txt`.
///
/// run with:
/// `cargo test -p interop --test interop generate_kat -- --ignored --nocapture`
///
/// fixed inputs, never change them without regenerating both files:
/// - suite 0x01: ikm `0x5a` x 64, prng seed `0x31` x 32
/// - suite 0x02: ikm `0x6b` x 32, prng seed `0x32` x 32
/// - info: `wcp_core::info(b"kat", b"base" | b"hybrid")`
/// - aad: `b"kat-aad"`, pt: `b"wcp kat plaintext"`
///
/// the prng is the libcrux hmac-drbg seeded with the fixed bytes, so the
/// encapsulation is deterministic. each envelope is opened with wcp-core
/// before it is written.
#[test]
#[ignore = "writes the committed kat vectors"]
fn generate_kat() {
    let info_base = wcp_core::info(b"kat", b"base").unwrap();
    let info_hybrid = wcp_core::info(b"kat", b"hybrid").unwrap();
    let aad = b"kat-aad";
    let pt = b"wcp kat plaintext";

    // suite 0x01: ml-kem-768 / shake128 / aes-gcm-128
    let ikm = [0x5a; 64];
    let prng_seed = [0x31; 32];
    let mut hpke = Hpke::<HpkeLibcrux>::new_with_rng(
        Mode::Base,
        KemAlgorithm::MlKem768,
        KdfAlgorithm::Shake128,
        AeadAlgorithm::Aes128Gcm,
        HpkeLibcruxPrng::from_seed(prng_seed),
    );
    let (sk, pk) = hpke.derive_key_pair(&ikm).unwrap().into_keys();
    let mut full_aad = vec![1u8, wcp_core::SUITE];
    full_aad.extend_from_slice(aad);
    let (enc, ct) = hpke
        .seal(&pk, &info_base, &full_aad, pt, None, None, None)
        .unwrap();
    let mut envelope = vec![1u8, wcp_core::SUITE];
    envelope.extend_from_slice(&enc);
    envelope.extend_from_slice(&ct);

    let wcp_sk = wcp_core::PrivateKey::from_seed(sk.as_slice()).unwrap();
    assert_eq!(
        wcp_core::open(&info_base, &wcp_sk, &envelope, aad).unwrap(),
        pt
    );
    assert_eq!(
        wcp_core::KeyPair::from_seed(sk.as_slice())
            .unwrap()
            .public()
            .as_bytes(),
        pk.as_slice()
    );

    let base = vector_text(
        "hpke-rs/libcrux base vector",
        wcp_core::SUITE,
        &ikm,
        prng_seed,
        &info_base,
        aad,
        pt,
        sk.as_slice(),
        pk.as_slice(),
        &envelope,
    );

    // suite 0x02: x-wing / shake128 / aes-gcm-128
    let ikm = [0x6b; 32];
    let prng_seed = [0x32; 32];
    let mut hpke = Hpke::<HpkeLibcrux>::new_with_rng(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::Shake128,
        AeadAlgorithm::Aes128Gcm,
        HpkeLibcruxPrng::from_seed(prng_seed),
    );
    let (sk, pk) = hpke.derive_key_pair(&ikm).unwrap().into_keys();
    let mut full_aad = vec![1u8, wcp_core::hybrid::SUITE];
    full_aad.extend_from_slice(aad);
    let (enc, ct) = hpke
        .seal(&pk, &info_hybrid, &full_aad, pt, None, None, None)
        .unwrap();
    let mut envelope = vec![1u8, wcp_core::hybrid::SUITE];
    envelope.extend_from_slice(&enc);
    envelope.extend_from_slice(&ct);

    let wcp_sk = wcp_core::hybrid::PrivateKey::from_seed(sk.as_slice()).unwrap();
    assert_eq!(
        wcp_core::hybrid::open(&info_hybrid, &wcp_sk, &envelope, aad).unwrap(),
        pt
    );
    assert_eq!(
        wcp_core::hybrid::KeyPair::from_seed(sk.as_slice())
            .unwrap()
            .public()
            .as_bytes(),
        pk.as_slice()
    );

    let hybrid = vector_text(
        "hpke-rs/libcrux hybrid vector",
        wcp_core::hybrid::SUITE,
        &ikm,
        prng_seed,
        &info_hybrid,
        aad,
        pt,
        sk.as_slice(),
        pk.as_slice(),
        &envelope,
    );

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/data");
    std::fs::write(dir.join("kat-base.txt"), base).unwrap();
    std::fs::write(dir.join("kat-hybrid.txt"), hybrid).unwrap();
}
