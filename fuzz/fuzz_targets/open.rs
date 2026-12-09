#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{
    Envelope, KeyPair, PrivateKey, Psk, PublicKey, TAG_LEN, export, export_psk, open_inout,
    open_psk, seal_with_rng,
};

const SK: [u8; 64] = [0x5a; 64];
const IKM: [u8; 64] = [0x51; 64];

// 0xaa marks bytes the library never wrote
const SENTINEL: u8 = 0xaa;

// small deterministic rng for sealing
struct FixedRng(u64);

impl FixedRng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn step(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

impl TryRng for FixedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.step() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.step())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.step().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }

    // first byte picks the info length, the rest is the envelope
    let info_len = (data[0] as usize) % (data.len() - 1);
    let info = &data[1..1 + info_len];
    let env = &data[1 + info_len..];
    let aad = &data[..1];

    let _ = PublicKey::from_bytes(data);
    let _ = PrivateKey::from_seed(data);

    if let Ok(sk) = PrivateKey::from_seed(&SK) {
        let mut aad_buf = vec![0u8; wcp_core::HEADER_LEN + aad.len()];
        let mut out = [SENTINEL; 4096];
        let res = open_inout(info, &sk, env, aad, &mut aad_buf, &mut out);

        // on error the buffer is either untouched (early error, e.g. bad key
        // setup) or fully zeroed (aead failure). anything else means a partial
        // plaintext was left behind.
        if let (Err(e), Ok(parsed)) = (&res, Envelope::parse(env)) {
            let _ = parsed.metadata();
            if e.is_authentication() {
                let body = parsed.ct().len() - TAG_LEN;
                if body <= out.len() {
                    let zeroed = out[..body].iter().all(|&b| b == 0);
                    let untouched = out[..body].iter().all(|&b| b == SENTINEL);
                    assert!(zeroed || untouched, "partial plaintext left in out");
                }
            }
        }

        // arbitrary 32-byte seed for the hybrid key
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = data.get(i).copied().unwrap_or(0);
        }
        if let Ok(hsk) = wcp_core::hybrid::PrivateKey::from_seed(&seed) {
            let _ = wcp_core::hybrid::open(info, &hsk, env, aad);
        }

        // base and psk operations on arbitrary envelope bytes
        let mut secret = [0u8; 32];
        let _ = export(info, &sk, env, b"ctx", &mut secret);
        if let Ok(psk) = Psk::new(&[0x33; 32], b"id") {
            let _ = open_psk(info, &sk, &psk, env, aad);
            let _ = export_psk(info, &sk, &psk, env, b"ctx", &mut secret);
        }

        // deterministic tamper case: a valid envelope with a flipped tag
        // reaches the aead, so the buffer must be zeroed exactly.
        if let Ok(kp) = KeyPair::from_ikm(&IKM) {
            if let Ok(ctx) = wcp_core::info(b"fuzz", b"") {
                let mut rng = FixedRng::new(0x9e37_79b9_7f4a_7c15);
                if let Ok(mut sealed) = seal_with_rng(&ctx, kp.public(), b"x", aad, &mut rng) {
                    if let Some(last) = sealed.last_mut() {
                        *last ^= 0xff;
                    }
                    if let Ok(parsed) = Envelope::parse(&sealed) {
                        let _ = parsed.metadata();
                        let body = parsed.ct().len() - TAG_LEN;
                        let mut aad_buf = vec![0u8; wcp_core::HEADER_LEN + aad.len()];
                        let mut out = [SENTINEL; 4096];
                        let r =
                            open_inout(&ctx, kp.private(), &sealed, aad, &mut aad_buf, &mut out);
                        assert!(matches!(r, Err(ref e) if e.is_authentication()));
                        assert!(
                            out[..body].iter().all(|&b| b == 0),
                            "aead failure must zero the output buffer"
                        );
                    }
                }
            }
        }
    }

    let _ = KeyPair::from_ikm(data);
});
