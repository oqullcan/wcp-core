//! optional ml-dsa-65 signatures.

use alloc::vec::Vec;

use ml_dsa::{Keypair, MlDsa65, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroize;

use crate::Error;

/// verifying key length in bytes.
pub const VERIFY_LEN: usize = 1952;

/// signature length in bytes.
pub const SIG_LEN: usize = 3309;

/// seed length in bytes.
pub const SEED_LEN: usize = 32;

// keep the public lengths tied to the ml-dsa parameter-set sizes.
const _: () = assert!(VERIFY_LEN == core::mem::size_of::<ml_dsa::EncodedVerifyingKey<MlDsa65>>());
const _: () = assert!(SIG_LEN == core::mem::size_of::<ml_dsa::EncodedSignature<MlDsa65>>());

/// signature key pair.
///
/// # Examples
///
/// ```
/// use wcp_core::sig::KeyPair;
///
/// let keys = KeyPair::from_seed(&[0x42; 32]).unwrap();
/// let vk = keys.verifying_key();
/// let sig = keys.sign(b"message").unwrap();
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
    ///
    /// equivalent to `sign_with_context(msg, b"")`.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_with_context(msg, b"")
    }

    /// sign a message with a fips 204 context string.
    ///
    /// the context separates this use from other protocols that share the
    /// signing key. it is at most 255 bytes.
    ///
    /// # Errors
    /// Returns `bad length` if `context` is longer than 255 bytes. Returns
    /// [`Error::Crypto`] if ml-dsa fails to produce a signature; that is not
    /// an authentication failure, but the error type has no more specific
    /// variant for it.
    ///
    /// # Examples
    ///
    /// ```
    /// use wcp_core::sig::{KeyPair, verify_with_context};
    ///
    /// let keys = KeyPair::from_seed(&[0x42; 32]).unwrap();
    /// let sig = keys.sign_with_context(b"message", b"myapp/v1").unwrap();
    /// verify_with_context(&keys.verifying_key(), b"message", b"myapp/v1", &sig).unwrap();
    /// assert!(verify_with_context(&keys.verifying_key(), b"message", b"other", &sig).is_err());
    /// ```
    pub fn sign_with_context(&self, msg: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        if context.len() > 255 {
            return Err(Error::BadLength);
        }
        self.signing
            .expanded_key()
            .sign_deterministic(msg, context)
            .map(|sig| sig.encode().as_slice().to_vec())
            .map_err(|_| Error::Crypto)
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
/// let sig = keys.sign(b"message").unwrap();
/// verify(&keys.verifying_key(), b"message", &sig).unwrap();
/// assert!(verify(&keys.verifying_key(), b"other", &sig).is_err());
/// ```
pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    verify_with_context(public, msg, b"", sig)
}

/// verify a signature with a fips 204 context string.
///
/// # Errors
/// Returns `bad length` for wrong key or signature sizes, or a context longer
/// than 255 bytes. Returns `bad signature` when verification fails.
pub fn verify_with_context(
    public: &[u8],
    msg: &[u8],
    context: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    if public.len() != VERIFY_LEN || sig.len() != SIG_LEN || context.len() > 255 {
        return Err(Error::BadLength);
    }
    // the length check above makes this conversion infallible.
    let mut pk_bytes = ml_dsa::EncodedVerifyingKey::<MlDsa65>::default();
    pk_bytes.copy_from_slice(public);
    let pk = VerifyingKey::<MlDsa65>::decode(&pk_bytes);
    let sig = Signature::<MlDsa65>::try_from(sig).map_err(|_| Error::BadSignature)?;
    if pk.verify_with_context(msg, context, &sig) {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}
