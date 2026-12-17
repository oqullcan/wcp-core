#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]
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

/// optional pem-like armor for envelopes.
#[cfg(feature = "armor")]
#[cfg_attr(docsrs, doc(cfg(feature = "armor")))]
pub mod armor;
/// envelope format and operations.
pub mod env;
/// error type.
pub mod err;
/// optional hybrid suite.
#[cfg(feature = "hybrid-inout")]
#[cfg_attr(docsrs, doc(cfg(any(feature = "hybrid", feature = "hybrid-inout"))))]
pub mod hybrid;
/// key types.
pub mod key;
/// optional libcrux-backed kem.
#[cfg(feature = "libcrux")]
#[cfg_attr(docsrs, doc(cfg(feature = "libcrux")))]
pub(crate) mod libcrux;
/// optional ml-dsa-65 signatures.
#[cfg(feature = "sig")]
#[cfg_attr(docsrs, doc(cfg(feature = "sig")))]
pub mod sig;
/// optional bech32 text encoding for keys.
#[cfg(feature = "text")]
#[cfg_attr(docsrs, doc(cfg(feature = "text")))]
pub mod text;

pub use env::{
    Envelope, Metadata, SuiteKind, export, info_into, open_inout, open_inout_slice,
    seal_inout_slice, seal_inout_with_rng,
};
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub use env::{
    OwnedPsk, Psk, export_authenticated, export_psk, export_psk_authenticated, info, open,
    open_capped, open_exact, open_owned, open_psk, open_psk_capped, open_psk_exact, open_psk_owned,
    seal_psk_with_rng, seal_with_rng,
};
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub use env::{seal, seal_psk};
pub use err::Error;
pub use hpke::rand_core;
pub use key::{KeyPair, PrivateKey, PublicKey};

/// plaintext buffer that wipes itself on drop.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub use zeroize::Zeroizing;

/// wire version.
pub const VERSION: u8 = 1;

/// suite id: ml-kem-768 / shake128 / aes-gcm-128.
pub const SUITE: u8 = 1;

// suite id: x-wing / shake128 / aes-gcm-128. defined unconditionally so the
// value has one source even when the hybrid module is not compiled in.
pub(crate) const XWING_SUITE: u8 = 2;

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
    #[cfg(feature = "hybrid-inout")]
    XWing,
}

impl Suite {
    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::MlKem768 => SUITE,
            #[cfg(feature = "hybrid-inout")]
            Self::XWing => XWING_SUITE,
        }
    }

    pub(crate) const fn enc_len(self) -> usize {
        match self {
            Self::MlKem768 => ENC_LEN,
            #[cfg(feature = "hybrid-inout")]
            Self::XWing => crate::hybrid::ENC_LEN,
        }
    }

    pub(crate) fn from_id(id: u8) -> Option<Self> {
        match id {
            SUITE => Some(Self::MlKem768),
            #[cfg(feature = "hybrid-inout")]
            x if x == XWING_SUITE => Some(Self::XWing),
            _ => None,
        }
    }
}

// suite ids must stay distinct, or from_id would shadow the hybrid arm.
const _: () = assert!(SUITE != XWING_SUITE);

// internal hpke suite types, not part of the public api
#[cfg(not(feature = "libcrux"))]
pub(crate) type Kem = hpke::kem::MlKem768;
#[cfg(feature = "libcrux")]
pub(crate) type Kem = crate::libcrux::MlKem768Libcrux;
pub(crate) type Kdf = hpke::kdf::KdfShake128;
pub(crate) type Aead = hpke::aead::AesGcm128;

// wire lengths must stay in sync with the hpke types that define them.
use hpke::{Kem as KemTrait, Serializable, hybrid_array::typenum::Unsigned};

const _: () =
    assert!(PUBLIC_LEN == <<Kem as KemTrait>::PublicKey as Serializable>::OutputSize::USIZE);
const _: () =
    assert!(PRIVATE_SEED_LEN == <<Kem as KemTrait>::PrivateKey as Serializable>::OutputSize::USIZE);
const _: () =
    assert!(ENC_LEN == <<Kem as KemTrait>::EncappedKey as Serializable>::OutputSize::USIZE);
const _: () = assert!(TAG_LEN == <hpke::aead::AeadTag<Aead> as Serializable>::OutputSize::USIZE);

#[cfg(feature = "hybrid-inout")]
const _: () = assert!(
    crate::hybrid::PUBLIC_LEN
        == <<crate::hybrid::Kem as KemTrait>::PublicKey as Serializable>::OutputSize::USIZE
);
#[cfg(feature = "hybrid-inout")]
const _: () = assert!(
    crate::hybrid::PRIVATE_SEED_LEN
        == <<crate::hybrid::Kem as KemTrait>::PrivateKey as Serializable>::OutputSize::USIZE
);
#[cfg(feature = "hybrid-inout")]
const _: () = assert!(
    crate::hybrid::ENC_LEN
        == <<crate::hybrid::Kem as KemTrait>::EncappedKey as Serializable>::OutputSize::USIZE
);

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
        #[cfg(feature = "hybrid-inout")]
        assert_eq!(
            Suite::XWing.enc_len(),
            <<crate::hybrid::Kem as KemTrait>::EncappedKey as Serializable>::OutputSize::USIZE
        );
    }

    // hpke kem/kdf/aead ids for the given suite id, from the SPEC registry table.
    fn spec_suite_row(id: u8) -> Option<(u16, u16, u16)> {
        for line in include_str!("../SPEC.md").lines() {
            let rest = match line.strip_prefix("| `0x") {
                Some(rest) => rest,
                None => continue,
            };
            let row_id = match u8::from_str_radix(rest.split('`').next()?, 16) {
                Ok(row_id) => row_id,
                Err(_) => continue,
            };
            if row_id != id {
                continue;
            }
            let last = line.rsplit('|').nth(1)?;
            let mut ids = last
                .split('`')
                .filter_map(|t| t.trim().strip_prefix("0x"))
                .filter_map(|t| u16::from_str_radix(t, 16).ok());
            return Some((ids.next()?, ids.next()?, ids.next()?));
        }
        None
    }

    // enc length for the given suite id, from the SPEC bytes block.
    fn spec_bytes(suite: u8) -> Option<usize> {
        let mut block = false;
        for line in include_str!("../SPEC.md").lines() {
            if line.trim_start().starts_with("```") {
                block = !block;
                continue;
            }
            if !block {
                continue;
            }
            let mut t = line.split_whitespace();
            if t.next() != Some("1") {
                continue;
            }
            let s = match t.next().and_then(|x| x.parse::<u8>().ok()) {
                Some(s) => s,
                None => continue,
            };
            let enc = match t.next().and_then(|x| x.parse::<usize>().ok()) {
                Some(enc) => enc,
                None => continue,
            };
            if s == suite {
                return Some(enc);
            }
        }
        None
    }

    fn is_known(id: u8) -> bool {
        #[allow(unused_mut)]
        let mut known = id == Suite::MlKem768.id();
        #[cfg(feature = "hybrid-inout")]
        {
            known |= id == XWING_SUITE;
        }
        known
    }

    #[test]
    fn spec_registry_matches_suite() {
        let id = Suite::MlKem768.id();
        assert_eq!(id, 1, "suite 1 id");
        assert_eq!(Suite::MlKem768.enc_len(), 1088, "suite 1 enc len");
        assert_eq!(spec_bytes(id), Some(1088), "spec bytes suite 1");
        let (kem, kdf, aead) = spec_suite_row(id).expect("spec row for suite 1");
        assert_eq!(kem, <Kem as KemTrait>::KEM_ID, "suite 1 kem id");
        assert_eq!(kdf, <Kdf as hpke::kdf::Kdf>::KDF_ID, "suite 1 kdf id");
        assert_eq!(aead, <Aead as hpke::aead::Aead>::AEAD_ID, "suite 1 aead id");

        #[cfg(feature = "hybrid-inout")]
        {
            let id = Suite::XWing.id();
            assert_eq!(id, XWING_SUITE, "suite 2 id");
            assert_eq!(
                Suite::XWing.enc_len(),
                crate::hybrid::ENC_LEN,
                "suite 2 enc len"
            );
            assert_eq!(
                spec_bytes(id),
                Some(crate::hybrid::ENC_LEN),
                "spec bytes suite 2"
            );
            let (kem, kdf, aead) = spec_suite_row(id).expect("spec row for suite 2");
            assert_eq!(
                kem,
                <crate::hybrid::Kem as KemTrait>::KEM_ID,
                "suite 2 kem id"
            );
            assert_eq!(kdf, <Kdf as hpke::kdf::Kdf>::KDF_ID, "suite 2 kdf id");
            assert_eq!(aead, <Aead as hpke::aead::Aead>::AEAD_ID, "suite 2 aead id");
        }

        for id in 0x01u8..=0x7f {
            let got = Suite::from_id(id);
            if is_known(id) {
                assert_eq!(got.map(Suite::id), Some(id), "known id roundtrip");
            } else {
                assert_eq!(got, None, "unknown id must be rejected");
            }
        }
        assert_eq!(Suite::from_id(0x00), None, "id 0 rejected");
        assert_eq!(Suite::from_id(0x80), None, "id 0x80 rejected");
    }
}
