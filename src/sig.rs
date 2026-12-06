//! optional ml-dsa-65 signatures.

use alloc::vec::Vec;

use ml_dsa::{Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::Error;

/// verifying key length in bytes.
pub const VERIFY_LEN: usize = 1952;

/// signature length in bytes.
pub const SIG_LEN: usize = 3309;

/// signature key pair.
pub struct SigKeyPair {
    signing: SigningKey<MlDsa65>,
}

impl SigKeyPair {
    /// derive a key pair from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let seed = ml_dsa::Seed::from(*seed);
        Self {
            signing: SigningKey::<MlDsa65>::from_seed(&seed),
        }
    }

    /// verifying key bytes.
    pub fn public_bytes(&self) -> Vec<u8> {
        self.signing.verifying_key().encode().as_slice().to_vec()
    }

    /// sign a message.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing.sign(msg).encode().as_slice().to_vec()
    }
}

/// verify a signature.
pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    if public.len() != VERIFY_LEN || sig.len() != SIG_LEN {
        return Err(Error::BadLength);
    }
    let pk_bytes =
        ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public).map_err(|_| Error::BadKey)?;
    let pk = VerifyingKey::<MlDsa65>::decode(&pk_bytes);
    let sig = Signature::<MlDsa65>::try_from(sig).map_err(|_| Error::BadLength)?;
    pk.verify(msg, &sig).map_err(|_| Error::BadSignature)
}
