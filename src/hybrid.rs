//! optional x25519 + ml-kem-768 hybrid suite.

use hpke::{Deserializable, Kem as KemTrait, Serializable};
use zeroize::Zeroize;

use crate::Error;
#[cfg(feature = "std")]
use crate::env::seal_base_sys;
#[cfg(feature = "std")]
use crate::env::seal_psk_base_sys;
use crate::env::{
    Envelope, Psk, export_base, export_psk_base, open_base, open_inout_base, open_psk_base,
    seal_base, seal_inout_base, seal_psk_base,
};

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// suite id: x-wing (x25519 + ml-kem-768) / shake128 / aes-gcm-128.
pub const SUITE: u8 = 2;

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
/// the variant that rejects non-contributory input is used.
pub type Kem = hpke::kem::XWingRejectNonContrib;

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

    /// raw seed.
    pub fn as_seed(&self) -> &[u8] {
        &self.0
    }

    fn hpke(&self) -> Result<<Kem as KemTrait>::PrivateKey, Error> {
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
        let mut out = [0u8; PUBLIC_LEN];
        out.copy_from_slice(pk.to_bytes().as_slice());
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
        let mut seed = [0u8; PRIVATE_SEED_LEN];
        let mut key = [0u8; PUBLIC_LEN];
        seed.copy_from_slice(sk_bytes.as_slice());
        key.copy_from_slice(pk.to_bytes().as_slice());
        sk_bytes[..].zeroize();
        let private = PrivateKey(seed);
        seed.zeroize();
        Self {
            private,
            public: PublicKey(key),
        }
    }
}

/// seal with caller-provided randomness.
#[cfg(feature = "alloc")]
pub fn seal_with_rng(
    info: &[u8],
    pk: &PublicKey,
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<Vec<u8>, Error> {
    seal_base::<Kem>(SUITE, info, &pk.hpke()?, pt, aad, rng)
}

/// seal with system randomness.
#[cfg(feature = "std")]
pub fn seal(info: &[u8], pk: &PublicKey, pt: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    seal_base_sys::<Kem>(SUITE, info, &pk.hpke()?, pt, aad)
}

/// open an envelope.
#[cfg(feature = "alloc")]
pub fn open(info: &[u8], sk: &PrivateKey, bytes: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let env = Envelope::parse(bytes)?;
    open_base::<Kem>(SUITE, info, &sk.hpke()?, &env, aad)
}

/// export a secret from an envelope.
pub fn export(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let env = Envelope::parse(bytes)?;
    export_base::<Kem>(SUITE, info, &sk.hpke()?, &env, ctx, out)
}

/// seal with a pre-shared key and caller-provided randomness.
#[cfg(feature = "alloc")]
pub fn seal_psk_with_rng(
    info: &[u8],
    pk: &PublicKey,
    psk: &Psk<'_>,
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<Vec<u8>, Error> {
    seal_psk_base::<Kem>(SUITE, info, &pk.hpke()?, psk, pt, aad, rng)
}

/// seal with a pre-shared key and system randomness.
#[cfg(feature = "std")]
pub fn seal_psk(
    info: &[u8],
    pk: &PublicKey,
    psk: &Psk<'_>,
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_psk_base_sys::<Kem>(SUITE, info, &pk.hpke()?, psk, pt, aad)
}

/// open a psk envelope.
#[cfg(feature = "alloc")]
pub fn open_psk(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let env = Envelope::parse(bytes)?;
    open_psk_base::<Kem>(SUITE, info, &sk.hpke()?, psk, &env, aad)
}

/// export a secret from a psk envelope.
///
/// like `export`, the hpke exporter does not authenticate the ciphertext.
#[cfg(feature = "alloc")]
pub fn export_psk(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let env = Envelope::parse(bytes)?;
    export_psk_base::<Kem>(SUITE, info, &sk.hpke()?, psk, &env, ctx, out)
}

/// seal into a caller-provided buffer, without allocating.
pub fn seal_inout_with_rng(
    info: &[u8],
    pk: &PublicKey,
    pt: &[u8],
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &mut [u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<usize, Error> {
    seal_inout_base::<Kem>(SUITE, info, &pk.hpke()?, pt, aad, aad_buf, out, rng)
}

/// open into a caller-provided buffer, without allocating.
///
/// on error, `out` is left in an unspecified state and must not be used.
pub fn open_inout(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let env = Envelope::parse(bytes)?;
    open_inout_base::<Kem>(SUITE, info, &sk.hpke()?, &env, aad, aad_buf, out)
}
