//! optional x25519 + ml-kem-768 hybrid suite.

use hpke::{Deserializable, Kem as KemTrait, Serializable};
use zeroize::Zeroize;

use zeroize::Zeroizing;

#[cfg(feature = "std")]
use crate::env::seal_base_sys;
#[cfg(feature = "std")]
use crate::env::seal_psk_base_sys;
use crate::env::{Envelope, export_base, open_inout_base, seal_inout_base};
#[cfg(feature = "alloc")]
use crate::env::{Psk, export_psk_base, open_base, open_psk_base, seal_base, seal_psk_base};
use crate::{Error, Suite};

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// suite id: x-wing (x25519 + ml-kem-768) / shake128 / aes-gcm-128.
pub const SUITE: u8 = crate::XWING_SUITE;

/// public key length in bytes.
pub const PUBLIC_LEN: usize = 1216;

/// private seed length in bytes.
pub const PRIVATE_SEED_LEN: usize = 32;

/// encapsulated key length in bytes.
pub const ENC_LEN: usize = 1120;

/// hybrid kem type.
///
/// X-Wing as implemented by hpke 0.15.2 (draft-connolly-cfrg-xwing-kem-06,
/// kem id `0x647a`). this is not rfc 10024's X25519MLKEM768 combiner, though
/// both combine x25519 with ml-kem-768.
///
/// the variant that rejects non-contributory input is used. it checks at
/// decapsulation only: x-wing parsing and encapsulation do not validate the x25519 half.
pub(crate) type Kem = hpke::kem::XWingRejectNonContrib;

/// public key.
///
/// # Examples
///
/// ```
/// use wcp_core::hybrid::{KeyPair, PublicKey};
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
/// the seed is zeroized on drop.
///
/// # Examples
///
/// ```
/// use wcp_core::hybrid::{KeyPair, PrivateKey};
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
    ///
    /// a non-contributory (low-order) x25519 half is not rejected by x-wing
    /// key parsing. sealing to such a key succeeds, but opening the envelope
    /// fails with [`Error::Crypto`].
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

    fn hpke(&self) -> Result<<Kem as KemTrait>::PublicKey, Error> {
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
    /// use wcp_core::hybrid::KeyPair;
    ///
    /// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
    /// let seed = keys.private().seed_zeroizing();
    /// assert_eq!(&*seed, keys.private().as_seed());
    /// ```
    pub fn seed_zeroizing(&self) -> Zeroizing<[u8; PRIVATE_SEED_LEN]> {
        Zeroizing::new(self.0)
    }

    fn hpke(&self) -> Result<<Kem as KemTrait>::PrivateKey, Error> {
        <<Kem as KemTrait>::PrivateKey as Deserializable>::from_bytes(&self.0)
            .map_err(|_| Error::BadKey)
    }
}

/// key pair.
/// # Examples
///
/// ```
/// use wcp_core::hybrid::KeyPair;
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
    /// least 32 bytes for real keys, the x-wing private seed length.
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
        let sk = private.hpke()?;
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
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// private key.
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

/// seal with caller-provided randomness.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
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
/// # #[cfg(feature = "alloc")]
/// # {
/// use wcp_core::{hybrid::seal_with_rng, info};
///
/// let keys = wcp_core::hybrid::KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let ctx = info(b"app", b"hybrid").unwrap();
/// let env = seal_with_rng(&ctx, keys.public(), b"payload", b"", &mut R(0)).unwrap();
/// assert!(env.len() > 2);
/// # }
/// ```
pub fn seal_with_rng(
    info: &[u8],
    pk: &PublicKey,
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<Vec<u8>, Error> {
    seal_base::<Kem>(Suite::XWing, info, &pk.hpke()?, pt, aad, rng)
}

/// seal with system randomness.
///
/// # Panics
/// Panics if the system rng fails.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
///
/// # Examples
///
/// ```
/// use wcp_core::{hybrid::{KeyPair, seal}, info};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"hybrid").unwrap();
/// let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// assert!(env.len() > 2);
/// ```
pub fn seal(info: &[u8], pk: &PublicKey, pt: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    seal_base_sys::<Kem>(Suite::XWing, info, &pk.hpke()?, pt, aad)
}

/// open an envelope.
///
/// the returned plaintext is not wiped on drop. use [`open_owned`] when you
/// want it zeroized automatically.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{hybrid::{KeyPair, open, seal}, info};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"hybrid").unwrap();
/// let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// assert_eq!(open(&ctx, keys.private(), &env, b"").unwrap(), b"payload");
/// # }
/// ```
pub fn open(info: &[u8], sk: &PrivateKey, bytes: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let env = Envelope::parse(bytes)?;
    open_base::<Kem>(Suite::XWing, info, &sk.hpke()?, &env, aad)
}

/// open an envelope into a plaintext buffer that wipes itself on drop.
///
/// wraps [`open`]; the plaintext is zeroized when the returned value is
/// dropped.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{hybrid::{KeyPair, open_owned, seal}, info};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"hybrid").unwrap();
/// let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// let value = open_owned(&ctx, keys.private(), &env, b"").unwrap();
/// assert_eq!(&*value, b"payload");
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn open_owned(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    open(info, sk, bytes, aad).map(Zeroizing::new)
}

/// export a secret from an envelope.
///
/// the hpke exporter authenticates neither `enc` nor `ct`. tampering with
/// `enc` silently changes the derived secret (it feeds decapsulation), and
/// `ct` is not checked at all. `aad` is ignored too. use
/// [`export_authenticated`] when the envelope must be verified first.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{hybrid::{KeyPair, export, seal}, info};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"hybrid").unwrap();
/// let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// let mut secret = [0u8; 32];
/// export(&ctx, keys.private(), &env, b"export", &mut secret).unwrap();
/// # }
/// ```
pub fn export(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let env = Envelope::parse(bytes)?;
    export_base::<Kem>(Suite::XWing, info, &sk.hpke()?, &env, ctx, out)
}

/// export a secret from an envelope after authenticating it.
///
/// [`export`] does not authenticate the envelope: tampering with `enc`
/// silently yields a different secret and `ct` is not checked. this variant
/// first opens the envelope with [`open_owned`] (aad `b""`) and drops the
/// zeroized plaintext, then calls [`export`]. the cost is one extra open.
///
/// use [`export`] directly when you have already opened the envelope, to
/// avoid opening it twice.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{hybrid::{KeyPair, export_authenticated, seal}, info};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"hybrid").unwrap();
/// let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// let mut secret = [0u8; 32];
/// export_authenticated(&ctx, keys.private(), &env, b"export", &mut secret).unwrap();
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn export_authenticated(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    drop(open_owned(info, sk, bytes, b"")?);
    export(info, sk, bytes, ctx, out)
}

/// seal with a pre-shared key and caller-provided randomness.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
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
/// # #[cfg(feature = "alloc")]
/// # {
/// use wcp_core::{Psk, hybrid::seal_psk_with_rng, info};
///
/// let keys = wcp_core::hybrid::KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"hybrid-psk").unwrap();
/// let env = seal_psk_with_rng(&ctx, keys.public(), &psk, b"payload", b"", &mut R(0)).unwrap();
/// assert!(env.len() > 2);
/// # }
/// ```
pub fn seal_psk_with_rng(
    info: &[u8],
    pk: &PublicKey,
    psk: &Psk<'_>,
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<Vec<u8>, Error> {
    seal_psk_base::<Kem>(Suite::XWing, info, &pk.hpke()?, psk, pt, aad, rng)
}

/// seal with a pre-shared key and system randomness.
///
/// # Panics
/// Panics if the system rng fails.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
///
/// # Examples
///
/// ```
/// use wcp_core::{Psk, hybrid::{KeyPair, seal_psk}, info};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"hybrid-psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// assert!(env.len() > 2);
/// ```
pub fn seal_psk(
    info: &[u8],
    pk: &PublicKey,
    psk: &Psk<'_>,
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_psk_base_sys::<Kem>(Suite::XWing, info, &pk.hpke()?, psk, pt, aad)
}

/// open a psk envelope.
///
/// the returned plaintext is not wiped on drop. use [`open_psk_owned`] when
/// you want it zeroized automatically.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Psk, hybrid::{KeyPair, open_psk, seal_psk}, info};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"hybrid-psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// assert_eq!(open_psk(&ctx, keys.private(), &psk, &env, b"").unwrap(), b"payload");
/// # }
/// ```
pub fn open_psk(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let env = Envelope::parse(bytes)?;
    open_psk_base::<Kem>(Suite::XWing, info, &sk.hpke()?, psk, &env, aad)
}

/// open a psk envelope into a plaintext buffer that wipes itself on drop.
///
/// wraps [`open_psk`]; the plaintext is zeroized when the returned value is
/// dropped.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Psk, hybrid::{KeyPair, open_psk_owned, seal_psk}, info};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"hybrid-psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// let value = open_psk_owned(&ctx, keys.private(), &psk, &env, b"").unwrap();
/// assert_eq!(&*value, b"payload");
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn open_psk_owned(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    open_psk(info, sk, psk, bytes, aad).map(Zeroizing::new)
}

/// export a secret from a psk envelope.
///
/// like `export`, the hpke exporter does not authenticate the ciphertext.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Psk, hybrid::{KeyPair, export_psk, seal_psk}, info};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"hybrid-psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// let mut secret = [0u8; 32];
/// export_psk(&ctx, keys.private(), &psk, &env, b"export", &mut secret).unwrap();
/// # }
/// ```
pub fn export_psk(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let env = Envelope::parse(bytes)?;
    export_psk_base::<Kem>(Suite::XWing, info, &sk.hpke()?, psk, &env, ctx, out)
}

/// export a secret from a psk envelope after authenticating it.
///
/// like [`export_authenticated`], but for psk envelopes: it opens with
/// [`open_psk_owned`] (aad `b""`) before calling [`export_psk`], at the cost of
/// one extra open.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Psk, hybrid::{KeyPair, export_psk_authenticated, seal_psk}, info};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"hybrid-psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// let mut secret = [0u8; 32];
/// export_psk_authenticated(&ctx, keys.private(), &psk, &env, b"export", &mut secret).unwrap();
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn export_psk_authenticated(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    drop(open_psk_owned(info, sk, psk, bytes, b"")?);
    export_psk(info, sk, psk, bytes, ctx, out)
}

/// seal into a caller-provided buffer, without allocating.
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
/// use wcp_core::{HEADER_LEN, TAG_LEN, hybrid::{ENC_LEN, seal_inout_with_rng}};
///
/// let keys = wcp_core::hybrid::KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let mut aad_buf = [0u8; 2];
/// let mut env = [0u8; HEADER_LEN + ENC_LEN + 5 + TAG_LEN];
/// let mut rng = R(0);
/// let len = seal_inout_with_rng(
///     b"info", keys.public(), b"hello", b"", &mut aad_buf, &mut env, &mut rng,
/// ).unwrap();
/// assert_eq!(len, env.len());
/// ```
pub fn seal_inout_with_rng(
    info: &[u8],
    pk: &PublicKey,
    pt: &[u8],
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &mut [u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<usize, Error> {
    seal_inout_base::<Kem>(Suite::XWing, info, &pk.hpke()?, pt, aad, aad_buf, out, rng)
}

/// open into a caller-provided buffer, without allocating.
///
/// on error, `out` is left in an unspecified state and must not be used.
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
/// use wcp_core::{HEADER_LEN, TAG_LEN, hybrid::{ENC_LEN, open_inout, seal_inout_with_rng}};
///
/// let keys = wcp_core::hybrid::KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let mut aad_buf = [0u8; 2];
/// let mut env = [0u8; HEADER_LEN + ENC_LEN + 5 + TAG_LEN];
/// let mut rng = R(0);
/// let len = seal_inout_with_rng(
///     b"info", keys.public(), b"hello", b"", &mut aad_buf, &mut env, &mut rng,
/// ).unwrap();
///
/// let mut out = [0u8; 5];
/// let mut aad_buf = [0u8; 2];
/// let m = open_inout(b"info", keys.private(), &env[..len], b"", &mut aad_buf, &mut out).unwrap();
/// assert_eq!(&out[..m], b"hello");
/// ```
pub fn open_inout(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let env = Envelope::parse(bytes)?;
    open_inout_base::<Kem>(Suite::XWing, info, &sk.hpke()?, &env, aad, aad_buf, out)
}
