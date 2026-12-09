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

impl Error {
    /// whether the error is an authentication failure.
    ///
    /// true only for [`Error::Crypto`]: the envelope may be wrong or tampered.
    /// the error deliberately does not say which.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(wcp_core::Error::Crypto.is_authentication());
    /// assert!(!wcp_core::Error::BadVersion.is_authentication());
    /// ```
    pub const fn is_authentication(self) -> bool {
        matches!(self, Self::Crypto)
    }

    /// stable machine-readable code.
    ///
    /// the returned strings are stable and can be matched on.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(wcp_core::Error::BadVersion.code(), "bad_version");
    /// assert_eq!(wcp_core::Error::Crypto.code(), "crypto");
    /// ```
    pub const fn code(self) -> &'static str {
        match self {
            Self::BadVersion => "bad_version",
            Self::BadSuite => "bad_suite",
            Self::BadLength => "bad_length",
            Self::BadKey => "bad_key",
            Self::BadPsk => "bad_psk",
            Self::BadSignature => "bad_signature",
            Self::Crypto => "crypto",
        }
    }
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
