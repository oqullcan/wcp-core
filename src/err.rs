use core::fmt;

/// library error.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "alloc")]
/// # {
/// let err = wcp_core::Error::BadLength;
/// assert_eq!(err.to_string(), "bad length");
/// # }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// unsupported wire version.
    BadVersion,
    /// unsupported suite.
    BadSuite,
    /// wrong byte length.
    BadLength,
    /// invalid key bytes.
    BadKey,
    /// psk and psk id must both be empty or both be non-empty.
    BadPsk,
    /// invalid signature.
    BadSignature,
    /// crypto operation failed.
    ///
    /// deliberately merges wrong key, bad tag, wrong aad and tampering, so the
    /// error cannot be used as a decryption oracle.
    ///
    /// `export` failures are not authentication.
    Crypto,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::BadVersion => "bad version",
            Self::BadSuite => "bad suite",
            Self::BadLength => "bad length",
            Self::BadKey => "bad key",
            Self::BadPsk => "bad psk",
            Self::BadSignature => "bad signature",
            Self::Crypto => "crypto error",
        };
        f.write_str(s)
    }
}

impl From<hpke::HpkeError> for Error {
    fn from(_: hpke::HpkeError) -> Self {
        Self::Crypto
    }
}

impl core::error::Error for Error {}
