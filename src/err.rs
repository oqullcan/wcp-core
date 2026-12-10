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
    /// invalid psk.
    ///
    /// the psk key and id must both be non-empty, the key must be at least 32
    /// bytes, and both must fit a hpke psk bundle.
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
    // new variants go at the end: inserting one earlier shifts the implicit
    // discriminants of the variants after it, which is a breaking change.
    /// envelope exceeds a caller-provided size cap.
    ///
    /// returned by the capped open functions before any allocation or crypto
    /// when the implied plaintext length is greater than the cap. the envelope
    /// may be well-formed: this is a policy limit, not a wire-format error.
    TooLarge,
    /// malformed armor text.
    ///
    /// the begin or end marker is wrong or missing, a line is too long or an
    /// empty or short line is not the last data line, a character is outside
    /// the base64 alphabet (including embedded whitespace and invalid utf-8),
    /// padding or trailing bits are non-canonical, or data follows the end
    /// marker. a too-small output buffer is [`Error::BadLength`], not this.
    BadArmor,
}

impl Error {
    /// whether the error is an authentication failure.
    ///
    /// true only for [`Error::Crypto`]: the envelope may be wrong or tampered.
    /// the error deliberately does not say which. `Crypto` also carries hpke
    /// errors that have no more specific variant (such as a reached message
    /// limit), so true means "possibly authentication", never a certainty.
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
            Self::TooLarge => "too_large",
            Self::BadKey => "bad_key",
            Self::BadArmor => "bad_armor",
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
            Self::TooLarge => "too large",
            Self::BadKey => "bad key",
            Self::BadArmor => "bad armor",
            Self::BadPsk => "bad psk",
            Self::BadSignature => "bad signature",
            Self::Crypto => "crypto error",
        };
        f.write_str(s)
    }
}

impl From<hpke::HpkeError> for Error {
    fn from(e: hpke::HpkeError) -> Self {
        match e {
            // export buffer too large: a length problem, not authentication
            hpke::HpkeError::KdfOutputTooLong => Self::BadLength,
            // wrong key, bad tag or tampering
            hpke::HpkeError::OpenError | hpke::HpkeError::SealError => Self::Crypto,
            // no more specific variant fits. message limit reached is not
            // authentication, but it cannot happen here (every operation uses a
            // fresh hpke context), and BadLength would be misleading, so it
            // stays Crypto.
            _ => Self::Crypto,
        }
    }
}

impl core::error::Error for Error {}
