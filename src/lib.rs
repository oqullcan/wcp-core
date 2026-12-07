#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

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
pub mod hybrid;
/// key types.
pub mod key;
/// optional ml-dsa-65 signatures.
#[cfg(feature = "sig")]
pub mod sig;

pub use env::{Envelope, Psk, export, open_inout, seal_inout, write_info};
#[cfg(feature = "alloc")]
pub use env::{info, open, open_psk, seal_psk_with_rng, seal_with_rng};
#[cfg(feature = "std")]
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
pub const PRIVATE_LEN: usize = 64;

/// encapsulated key length in bytes.
pub const ENC_LEN: usize = 1088;

/// aead tag length in bytes.
pub const TAG_LEN: usize = 16;

/// header length in bytes.
pub const HEADER_LEN: usize = 2;

/// header bytes.
pub const HEADER: [u8; HEADER_LEN] = [VERSION, SUITE];

/// kem type.
pub type Kem = hpke::kem::MlKem768;

/// kdf type.
pub type Kdf = hpke::kdf::KdfShake128;

/// aead type.
pub type Aead = hpke::aead::AesGcm128;
