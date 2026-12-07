use hpke::{Deserializable, Kem as KemTrait, Serializable};
use zeroize::Zeroize;

use crate::{Error, Kem, PRIVATE_SEED_LEN, PUBLIC_LEN};

/// public key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey([u8; PUBLIC_LEN]);

/// private seed.
pub struct PrivateKey([u8; PRIVATE_SEED_LEN]);

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PublicKey {
    /// parse a public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_LEN {
            return Err(Error::BadLength);
        }
        let mut out = [0u8; PUBLIC_LEN];
        out.copy_from_slice(bytes);
        <<Kem as KemTrait>::PublicKey as Deserializable>::from_bytes(&out)
            .map_err(|_| Error::BadKey)?;
        Ok(Self(out))
    }

    /// raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn hpke(&self) -> Result<<Kem as KemTrait>::PublicKey, Error> {
        <<Kem as KemTrait>::PublicKey as Deserializable>::from_bytes(&self.0)
            .map_err(|_| Error::BadKey)
    }
}

impl PrivateKey {
    /// parse a private seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        if seed.len() != PRIVATE_SEED_LEN {
            return Err(Error::BadLength);
        }
        let mut out = [0u8; PRIVATE_SEED_LEN];
        out.copy_from_slice(seed);
        let check = <<Kem as KemTrait>::PrivateKey as Deserializable>::from_bytes(&out);
        let key = Self(out);
        out.zeroize();
        check.map_err(|_| Error::BadKey)?;
        Ok(key)
    }

    /// raw seed.
    pub fn as_seed(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn hpke(&self) -> Result<<Kem as KemTrait>::PrivateKey, Error> {
        <<Kem as KemTrait>::PrivateKey as Deserializable>::from_bytes(&self.0)
            .map_err(|_| Error::BadKey)
    }
}

/// key pair.
pub struct KeyPair {
    private: PrivateKey,
    public: PublicKey,
}

impl KeyPair {
    /// generate a key pair from system randomness.
    ///
    /// # Panics
    /// Panics if the system rng fails.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn generate() -> Self {
        let (sk, pk) = <Kem as KemTrait>::gen_keypair();
        Self::from_hpke(sk, pk)
    }

    /// generate a key pair from caller-provided randomness.
    pub fn generate_with_rng(rng: &mut impl hpke::rand_core::CryptoRng) -> Self {
        let (sk, pk) = <Kem as KemTrait>::gen_keypair_with_rng(rng);
        Self::from_hpke(sk, pk)
    }

    /// derive a key pair from input keying material.
    ///
    /// `ikm` must be at least 32 bytes. use a uniformly random input of at
    /// least 64 bytes for real keys, the ml-kem-768 private seed length.
    pub fn from_ikm(ikm: &[u8]) -> Result<Self, Error> {
        if ikm.len() < 32 {
            return Err(Error::BadLength);
        }
        let (sk, pk) = <Kem as KemTrait>::derive_keypair(ikm);
        Ok(Self::from_hpke(sk, pk))
    }

    /// rebuild a key pair from a private seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        let private = PrivateKey::from_seed(seed)?;
        let sk = <<Kem as KemTrait>::PrivateKey as Deserializable>::from_bytes(private.as_seed())
            .map_err(|_| Error::BadKey)?;
        let pk = <Kem as KemTrait>::sk_to_pk(&sk);
        let bytes = pk.to_bytes();
        let mut out = [0u8; PUBLIC_LEN];
        out.copy_from_slice(bytes.as_slice());
        Ok(Self {
            private,
            public: PublicKey(out),
        })
    }

    /// public key.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// private key.
    pub fn private(&self) -> &PrivateKey {
        &self.private
    }

    fn from_hpke(sk: <Kem as KemTrait>::PrivateKey, pk: <Kem as KemTrait>::PublicKey) -> Self {
        let mut sk_bytes = sk.to_bytes();
        let pk_bytes = pk.to_bytes();
        let mut seed = [0u8; PRIVATE_SEED_LEN];
        let mut key = [0u8; PUBLIC_LEN];
        seed.copy_from_slice(sk_bytes.as_slice());
        key.copy_from_slice(pk_bytes.as_slice());
        sk_bytes[..].zeroize();
        let private = PrivateKey(seed);
        seed.zeroize();
        Self {
            private,
            public: PublicKey(key),
        }
    }
}
