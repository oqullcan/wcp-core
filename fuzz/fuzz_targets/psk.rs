#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{KeyPair, Psk, export_psk, open_psk, seal_psk_with_rng};

const IKM: [u8; 64] = [0x42; 64];
const PSK_KEY: [u8; 32] = [0x11; 32];
const PSK_ID: &[u8] = b"fixed-id";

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
    // arbitrary bytes as psk key and id
    let split = if data.is_empty() {
        0
    } else {
        data[0] as usize % data.len()
    };
    let (key, id) = data.split_at(split);
    let _ = Psk::new(key, id);

    // fixed keypair and psk, then a valid suite-1 envelope
    let kp = KeyPair::from_ikm(&IKM).expect("fixed ikm must derive a key pair");
    let psk = Psk::new(&PSK_KEY, PSK_ID).expect("fixed psk must parse");

    let info = b"fuzz";
    let aad = b"aad";
    let mut rng = FixedRng::new(0x9e37_79b9_7f4a_7c15);
    let Ok(env) = seal_psk_with_rng(info, kp.public(), &psk, b"payload", aad, &mut rng) else {
        return;
    };

    let opened = open_psk(info, kp.private(), &psk, &env, aad);
    assert_eq!(opened.as_deref(), Ok(b"payload".as_slice()));

    let mut out = [0u8; 32];
    assert!(export_psk(info, kp.private(), &psk, &env, b"ctx", &mut out).is_ok());

    // mutate the psk/id used against the valid envelope
    if let Ok(mutated) = Psk::new(key, id) {
        let _ = open_psk(info, kp.private(), &mutated, &env, aad);
        let _ = export_psk(info, kp.private(), &mutated, &env, b"ctx", &mut out);
    }
});
