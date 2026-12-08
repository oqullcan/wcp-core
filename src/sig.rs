//! optional ml-dsa-65 signatures.

use alloc::vec::Vec;

use ml_dsa::{Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::Zeroize;

use crate::Error;

/// verifying key length in bytes.
pub const VERIFY_LEN: usize = 1952;

/// signature length in bytes.
pub const SIG_LEN: usize = 3309;

/// seed length in bytes.
pub const SEED_LEN: usize = 32;

/// signature key pair.
///
/// # Examples
///
/// ```
/// use wcp_core::sig::KeyPair;
///
/// let keys = KeyPair::from_seed(&[0x42; 32]).unwrap();
/// let vk = keys.verifying_key();
/// let sig = keys.sign(b"message");
/// wcp_core::sig::verify(&vk, b"message", &sig).unwrap();
/// ```
pub struct KeyPair {
    signing: SigningKey<MlDsa65>,
}

impl KeyPair {
    /// derive a key pair from a 32-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        if seed.len() != SEED_LEN {
            return Err(Error::BadLength);
        }
        let mut bytes = [0u8; SEED_LEN];
        bytes.copy_from_slice(seed);
        let mut seed = ml_dsa::Seed::from(bytes);
        let signing = SigningKey::<MlDsa65>::from_seed(&seed);
        seed.zeroize();
        bytes.zeroize();
        Ok(Self { signing })
    }

    /// verifying key bytes.
    pub fn verifying_key(&self) -> Vec<u8> {
        self.signing.verifying_key().encode().as_slice().to_vec()
    }

    /// sign a message.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing.sign(msg).encode().as_slice().to_vec()
    }
}

/// verify a signature.
///
/// # Examples
///
/// ```
/// use wcp_core::sig::{KeyPair, verify};
///
/// let keys = KeyPair::from_seed(&[0x42; 32]).unwrap();
/// let sig = keys.sign(b"message");
/// verify(&keys.verifying_key(), b"message", &sig).unwrap();
/// assert!(verify(&keys.verifying_key(), b"other", &sig).is_err());
/// ```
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
