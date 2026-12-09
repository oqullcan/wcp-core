// deterministic rng for reproducible envelopes.

// only a subset of the integration tests use these helpers.
#![allow(dead_code)]

use wcp_core::rand_core::{Infallible, TryCryptoRng, TryRng};

pub struct Fixed {
    bytes: Vec<u8>,
    pos: usize,
}

impl Fixed {
    pub fn new(bytes: Vec<u8>) -> Self {
        assert!(
            !bytes.is_empty(),
            "Fixed rng needs at least one byte to cycle"
        );
        Self { bytes, pos: 0 }
    }

    pub fn reset(&mut self) {
        self.pos = 0;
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
