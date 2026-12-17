use hpke::{Deserializable, Kem as KemTrait, Serializable};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Kem, PRIVATE_SEED_LEN, PUBLIC_LEN};

/// public key.
///
/// its byte length is checked at compile time against the hpke kem type.
///
/// # Examples
///
/// ```
/// use wcp_core::{KeyPair, PublicKey};
///
/// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let bytes = keys.public().as_bytes();
/// let parsed = PublicKey::from_bytes(bytes).unwrap();
/// assert_eq!(&parsed, keys.public());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey([u8; PUBLIC_LEN]);

/// private seed.
///
/// the seed is zeroized on drop. its byte length is checked at compile time
/// against the hpke kem type.
///
/// # Examples
///
/// ```
/// use wcp_core::{KeyPair, PrivateKey};
///
/// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let seed = keys.private().as_seed();
/// let parsed = PrivateKey::from_seed(seed).unwrap();
/// assert_eq!(parsed.as_seed(), seed);
/// ```
pub struct PrivateKey([u8; PRIVATE_SEED_LEN]);

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for PrivateKey {}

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

    /// borrowed raw seed. secret slice; not a copy, never wiped.
    ///
    /// prefer [`seed_zeroizing`](Self::seed_zeroizing) when copying the seed
    /// out, so the copy wipes itself on drop. this slice aliases the key's
    /// own storage: copies made from it are the caller's responsibility.
    pub fn as_seed(&self) -> &[u8] {
        &self.0
    }

    /// copy of the raw seed in a buffer that wipes itself on drop.
    ///
    /// preferred copy-out path; use this instead of
    /// [`as_seed`](Self::as_seed) when you need to keep a copy.
    ///
    /// # Examples
    ///
    /// ```
    /// use wcp_core::KeyPair;
    ///
    /// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
    /// let seed = keys.private().seed_zeroizing();
    /// assert_eq!(&*seed, keys.private().as_seed());
    /// ```
    pub fn seed_zeroizing(&self) -> Zeroizing<[u8; PRIVATE_SEED_LEN]> {
        Zeroizing::new(self.0)
    }

    pub(crate) fn hpke(&self) -> Result<<Kem as KemTrait>::PrivateKey, Error> {
        <<Kem as KemTrait>::PrivateKey as Deserializable>::from_bytes(&self.0)
            .map_err(|_| Error::BadKey)
    }
}

/// key pair.
///
/// # Examples
///
/// ```
/// use wcp_core::KeyPair;
///
/// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let same = KeyPair::from_seed(keys.private().as_seed()).unwrap();
/// assert_eq!(keys.public(), same.public());
/// ```
pub struct KeyPair {
    private: PrivateKey,
    public: PublicKey,
}

impl KeyPair {
    /// generate a key pair from system randomness.
    ///
    /// # Examples
    ///
    /// ```
    /// let keys = wcp_core::KeyPair::generate();
    /// assert_eq!(keys.public().as_bytes().len(), wcp_core::PUBLIC_LEN);
    /// ```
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
    ///
    /// # Examples
    ///
    /// ```
    /// # struct R(u8);
    /// # impl wcp_core::rand_core::TryRng for R {
    /// #     type Error = core::convert::Infallible;
    /// #     fn try_next_u32(&mut self) -> Result<u32, Self::Error> { Ok(0) }
    /// #     fn try_next_u64(&mut self) -> Result<u64, Self::Error> { Ok(0) }
    /// #     fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> {
    /// #         for b in d { *b = self.0; self.0 = self.0.wrapping_add(1); }
    /// #         Ok(())
    /// #     }
    /// # }
    /// # impl wcp_core::rand_core::TryCryptoRng for R {}
    /// let keys = wcp_core::KeyPair::generate_with_rng(&mut R(0));
    /// assert_eq!(keys.public().as_bytes().len(), wcp_core::PUBLIC_LEN);
    /// ```
    pub fn generate_with_rng(rng: &mut impl hpke::rand_core::CryptoRng) -> Self {
        let (sk, pk) = <Kem as KemTrait>::gen_keypair_with_rng(rng);
        Self::from_hpke(sk, pk)
    }

    /// derive a key pair from input keying material.
    ///
    /// `ikm` must be at least 32 bytes. use a uniformly random input of at
    /// least 64 bytes for real keys, the ml-kem-768 private seed length.
    ///
    /// # Examples
    ///
    /// ```
    /// use wcp_core::KeyPair;
    ///
    /// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
    /// assert_eq!(keys.public().as_bytes().len(), wcp_core::PUBLIC_LEN);
    /// assert!(KeyPair::from_ikm(&[0x42; 31]).is_err());
    /// ```
    pub fn from_ikm(ikm: &[u8]) -> Result<Self, Error> {
        if ikm.len() < 32 {
            return Err(Error::BadLength);
        }
        let (sk, pk) = <Kem as KemTrait>::derive_keypair(ikm);
        Ok(Self::from_hpke(sk, pk))
    }

    /// rebuild a key pair from a private seed.
    ///
    /// # Examples
    ///
    /// ```
    /// use wcp_core::KeyPair;
    ///
    /// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
    /// let same = KeyPair::from_seed(keys.private().as_seed()).unwrap();
    /// assert_eq!(keys.public(), same.public());
    /// ```
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        let private = PrivateKey::from_seed(seed)?;
        let sk = <<Kem as KemTrait>::PrivateKey as Deserializable>::from_bytes(private.as_seed())
            .map_err(|_| Error::BadKey)?;
        let pk = <Kem as KemTrait>::sk_to_pk(&sk);
        let bytes = pk.to_bytes();
        if bytes.len() != PUBLIC_LEN {
            return Err(Error::BadKey);
        }
        let mut out = [0u8; PUBLIC_LEN];
        out.copy_from_slice(bytes.as_slice());
        Ok(Self {
            private,
            public: PublicKey(out),
        })
    }

    /// public key.
    ///
    /// See [`KeyPair`] for an example.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// private key.
    ///
    /// See [`KeyPair`] for an example.
    pub fn private(&self) -> &PrivateKey {
        &self.private
    }

    // sizes are checked at compile time by the array conversions
    fn from_hpke(sk: <Kem as KemTrait>::PrivateKey, pk: <Kem as KemTrait>::PublicKey) -> Self {
        let mut sk_bytes: [u8; PRIVATE_SEED_LEN] = sk.to_bytes().into();
        let pk_bytes: [u8; PUBLIC_LEN] = pk.to_bytes().into();
        let private = PrivateKey(sk_bytes);
        sk_bytes.zeroize();
        Self {
            private,
            public: PublicKey(pk_bytes),
        }
    }
}
