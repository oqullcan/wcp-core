#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! post-quantum sealed envelopes for rust.
//!
//! ```
//! # #[cfg(feature = "std")]
//! # {
//! use wcp_core::{KeyPair, info, open, seal};
//!
//! let keys = KeyPair::generate();
//! let ctx = info(b"app", b"record-1").unwrap();
//! let env = seal(&ctx, keys.public(), b"payload", b"aad").unwrap();
//! assert_eq!(open(&ctx, keys.private(), &env, b"aad").unwrap(), b"payload");
//! # }
//! ```

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

/// envelope format and operations.
pub mod env;
/// error type.
pub mod err;
/// optional hybrid suite.
#[cfg(feature = "hybrid")]
#[cfg_attr(docsrs, doc(cfg(feature = "hybrid")))]
pub mod hybrid;
/// key types.
pub mod key;
/// optional ml-dsa-65 signatures.
#[cfg(feature = "sig")]
#[cfg_attr(docsrs, doc(cfg(feature = "sig")))]
pub mod sig;

pub use env::{
    Envelope, Metadata, export, info_into, open_inout, open_inout_slice, seal_inout_slice,
    seal_inout_with_rng,
};
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub use env::{Psk, export_psk, info, open, open_psk, seal_psk_with_rng, seal_with_rng};
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub use env::{seal, seal_psk};
pub use err::Error;
pub use hpke::rand_core;
pub use key::{KeyPair, PrivateKey, PublicKey};

/// wire version.
pub const VERSION: u8 = 1;

/// suite id: ml-kem-768 / shake128 / aes-gcm-128.
pub const SUITE: u8 = 1;

/// public key length in bytes.
pub const PUBLIC_LEN: usize = 1184;

/// private seed length in bytes.
pub const PRIVATE_SEED_LEN: usize = 64;

/// encapsulated key length in bytes.
pub const ENC_LEN: usize = 1088;

/// aead tag length in bytes.
pub const TAG_LEN: usize = 16;

/// header length in bytes.
pub const HEADER_LEN: usize = 2;

/// header bytes.
pub const HEADER: [u8; HEADER_LEN] = [VERSION, SUITE];

/// wire suite, the single source for ids and encapsulated key lengths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Suite {
    MlKem768,
    #[cfg(feature = "hybrid")]
    XWing,
}

impl Suite {
    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::MlKem768 => SUITE,
            #[cfg(feature = "hybrid")]
            Self::XWing => crate::hybrid::SUITE,
        }
    }

    pub(crate) const fn enc_len(self) -> usize {
        match self {
            Self::MlKem768 => ENC_LEN,
            #[cfg(feature = "hybrid")]
            Self::XWing => crate::hybrid::ENC_LEN,
        }
    }

    pub(crate) fn from_id(id: u8) -> Option<Self> {
        match id {
            SUITE => Some(Self::MlKem768),
            #[cfg(feature = "hybrid")]
            x if x == crate::hybrid::SUITE => Some(Self::XWing),
            _ => None,
        }
    }
}

// suite ids must stay distinct, or from_id would shadow the hybrid arm.
#[cfg(feature = "hybrid")]
const _: () = assert!(SUITE != crate::hybrid::SUITE);

// internal hpke suite types, not part of the public api
pub(crate) type Kem = hpke::kem::MlKem768;
pub(crate) type Kdf = hpke::kdf::KdfShake128;
pub(crate) type Aead = hpke::aead::AesGcm128;

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::{Kem as KemTrait, Serializable, hybrid_array::typenum::Unsigned};

    #[test]
    fn suite_enc_len_matches_kem() {
        assert_eq!(
            Suite::MlKem768.enc_len(),
            <<Kem as KemTrait>::EncappedKey as Serializable>::OutputSize::USIZE
        );
        #[cfg(feature = "hybrid")]
        assert_eq!(
            Suite::XWing.enc_len(),
            <<crate::hybrid::Kem as KemTrait>::EncappedKey as Serializable>::OutputSize::USIZE
        );
    }
}
