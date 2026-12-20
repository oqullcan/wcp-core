use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
    hybrid_array::typenum::Unsigned,
};

use zeroize::Zeroize;

#[cfg(feature = "alloc")]
use zeroize::Zeroizing;

use crate::{Aead, Error, HEADER_LEN, Kdf, Kem, PrivateKey, PublicKey, Suite, TAG_LEN, VERSION};

/// typed suite identifier.
///
/// maps a wire suite id to a named kind, preserving unknown ids.
///
/// # Examples
///
/// ```
/// use wcp_core::SuiteKind;
///
/// assert_eq!(SuiteKind::from_id(wcp_core::SUITE), SuiteKind::MlKem768);
/// assert_eq!(SuiteKind::MlKem768.id(), wcp_core::SUITE);
/// assert_eq!(SuiteKind::MlKem768.name(), "mlkem768");
/// assert_eq!(SuiteKind::XWing.id(), 2);
/// assert_eq!(SuiteKind::Unknown(99).name(), "unknown");
/// assert_eq!(SuiteKind::Unknown(99).id(), 99);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SuiteKind {
    /// ml-kem-768 / shake128 / aes-gcm-128.
    MlKem768,
    /// x-wing (x25519 + ml-kem-768) / shake128 / aes-gcm-128.
    XWing,
    /// any other suite id, preserved as-is.
    Unknown(u8),
}

impl SuiteKind {
    /// map a wire suite id to its kind.
    pub const fn from_id(id: u8) -> Self {
        match id {
            crate::SUITE => Self::MlKem768,
            crate::XWING_SUITE => Self::XWing,
            other => Self::Unknown(other),
        }
    }

    /// wire suite id.
    pub const fn id(self) -> u8 {
        match self {
            Self::MlKem768 => crate::SUITE,
            Self::XWing => crate::XWING_SUITE,
            Self::Unknown(id) => id,
        }
    }

    /// stable suite name.
    ///
    /// `"mlkem768"` for [`MlKem768`](Self::MlKem768), `"xwing"` for
    /// [`XWing`](Self::XWing) and `"unknown"` for any other id. the name
    /// depends only on the id, not on which suites this build has compiled in.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "mlkem768",
            Self::XWing => "xwing",
            Self::Unknown(_) => "unknown",
        }
    }
}

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// sealed envelope view.
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Envelope, KeyPair, info, seal};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"ctx").unwrap();
/// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// let env = Envelope::parse(&bytes).unwrap();
/// assert_eq!(env.version(), wcp_core::VERSION);
/// assert_eq!(env.suite(), wcp_core::SUITE);
/// assert_eq!(env.enc().len(), wcp_core::ENC_LEN);
/// assert_eq!(env.ct().len(), 7 + wcp_core::TAG_LEN);
/// # }
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Envelope<'a> {
    version: u8,
    suite: u8,
    enc: &'a [u8],
    ct: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// wire version.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// suite id.
    pub fn suite(&self) -> u8 {
        self.suite
    }

    /// typed suite kind.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "std")]
    /// # {
    /// use wcp_core::{Envelope, KeyPair, SuiteKind, info, seal};
    ///
    /// let keys = KeyPair::generate();
    /// let ctx = info(b"app", b"ctx").unwrap();
    /// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
    /// assert_eq!(Envelope::parse(&bytes).unwrap().suite_kind(), SuiteKind::MlKem768);
    /// # }
    /// ```
    pub fn suite_kind(&self) -> SuiteKind {
        SuiteKind::from_id(self.suite)
    }

    /// whether the envelope uses the hybrid suite.
    ///
    /// true only for the x-wing suite, which exists with the `hybrid-inout`
    /// feature; always false in a default build. use this to express a
    /// fail-closed policy instead of comparing [`suite`](Self::suite) to a
    /// magic number.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "std")]
    /// # {
    /// use wcp_core::{Envelope, KeyPair, info, seal};
    ///
    /// let keys = KeyPair::generate();
    /// let ctx = info(b"app", b"ctx").unwrap();
    /// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
    /// assert!(!Envelope::parse(&bytes).unwrap().is_hybrid());
    /// # }
    /// ```
    pub fn is_hybrid(&self) -> bool {
        #[cfg(feature = "hybrid-inout")]
        {
            self.suite == crate::hybrid::SUITE
        }
        #[cfg(not(feature = "hybrid-inout"))]
        {
            false
        }
    }

    /// encapsulated key.
    pub fn enc(&self) -> &'a [u8] {
        self.enc
    }

    /// ciphertext, including the aead tag.
    pub fn ct(&self) -> &'a [u8] {
        self.ct
    }

    /// sizes and ids derived from the parsed header and body.
    ///
    /// this only reads the parsed envelope; it does not verify anything. the
    /// lengths are structural, and `payload_len` assumes a successful
    /// decryption.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "std")]
    /// # {
    /// use wcp_core::{Envelope, KeyPair, HEADER_LEN, ENC_LEN, TAG_LEN, info, seal};
    ///
    /// let keys = KeyPair::generate();
    /// let ctx = info(b"app", b"ctx").unwrap();
    /// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
    /// let meta = Envelope::parse(&bytes).unwrap().metadata();
    /// assert_eq!(meta.version, wcp_core::VERSION);
    /// assert_eq!(meta.suite, wcp_core::SUITE);
    /// assert_eq!(meta.enc_len, ENC_LEN);
    /// assert_eq!(meta.ct_len, 7 + TAG_LEN);
    /// assert_eq!(meta.payload_len, 7);
    /// assert_eq!(meta.overhead, HEADER_LEN + ENC_LEN + TAG_LEN);
    /// assert_eq!(meta.total, bytes.len());
    /// # }
    /// ```
    pub fn metadata(&self) -> Metadata {
        let enc_len = self.enc.len();
        let ct_len = self.ct.len();
        Metadata {
            version: self.version,
            suite: self.suite,
            header_len: HEADER_LEN,
            enc_len,
            ct_len,
            ciphertext_len: ct_len,
            payload_len: ct_len.saturating_sub(TAG_LEN),
            overhead: HEADER_LEN + enc_len + TAG_LEN,
            total: HEADER_LEN + enc_len + ct_len,
            min_padding: 0,
            max_padding: 0,
        }
    }

    /// parse an envelope.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "std")]
    /// # {
    /// use wcp_core::{Envelope, KeyPair, info, seal};
    ///
    /// let keys = KeyPair::generate();
    /// let ctx = info(b"app", b"ctx").unwrap();
    /// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
    /// assert!(Envelope::parse(&bytes).is_ok());
    /// assert!(Envelope::parse(&bytes[..10]).is_err());
    /// # }
    /// ```
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::BadLength);
        }
        if bytes[0] != VERSION {
            return Err(Error::BadVersion);
        }
        let suite = Suite::from_id(bytes[1]).ok_or(Error::BadSuite)?;
        let enc_len = suite.enc_len();
        if bytes.len() < HEADER_LEN + enc_len + TAG_LEN {
            return Err(Error::BadLength);
        }
        Ok(Self {
            version: bytes[0],
            suite: bytes[1],
            enc: &bytes[HEADER_LEN..HEADER_LEN + enc_len],
            ct: &bytes[HEADER_LEN + enc_len..],
        })
    }

    /// encode to bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "std")]
    /// # {
    /// use wcp_core::{Envelope, KeyPair, info, seal};
    ///
    /// let keys = KeyPair::generate();
    /// let ctx = info(b"app", b"ctx").unwrap();
    /// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
    /// let env = Envelope::parse(&bytes).unwrap();
    /// assert_eq!(env.encode(), bytes);
    /// # }
    /// ```
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.enc.len() + self.ct.len());
        out.push(self.version);
        out.push(self.suite);
        out.extend_from_slice(self.enc);
        out.extend_from_slice(self.ct);
        out
    }
}

/// sizes and ids derived from a parsed envelope.
///
/// built by [`Envelope::metadata`] from the parsed header and body only; it
/// carries no cryptographic verification. `payload_len` assumes a successful
/// decryption, and the other lengths are structural.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Envelope, KeyPair, info, seal};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"ctx").unwrap();
/// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// let meta = Envelope::parse(&bytes).unwrap().metadata();
/// assert_eq!(meta.payload_len, 7);
/// assert_eq!(meta.total, bytes.len());
/// # }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// wire version.
    pub version: u8,
    /// suite id.
    pub suite: u8,
    /// header length, always [`HEADER_LEN`].
    pub header_len: usize,
    /// encapsulated key length.
    pub enc_len: usize,
    /// ciphertext length, including the aead tag.
    pub ct_len: usize,
    /// ciphertext length, including the aead tag.
    ///
    /// same value as [`ct_len`](Self::ct_len); kept as a clear name next to
    /// [`header_len`](Self::header_len) and [`enc_len`](Self::enc_len).
    pub ciphertext_len: usize,
    /// plaintext length, assuming the envelope decrypts.
    pub payload_len: usize,
    /// bytes added to the payload: header, encapsulated key and tag.
    pub overhead: usize,
    /// total envelope length.
    pub total: usize,
    /// minimum padding in bytes.
    ///
    /// padding is not implemented: this is always `0` today. the field is
    /// reserved so adding padding later is not a breaking change.
    pub min_padding: usize,
    /// maximum padding in bytes.
    ///
    /// padding is not implemented: this is always `0` today. the field is
    /// reserved so adding padding later is not a breaking change.
    pub max_padding: usize,
}

impl Metadata {
    /// typed suite kind.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "std")]
    /// # {
    /// use wcp_core::{Envelope, KeyPair, SuiteKind, info, seal};
    ///
    /// let keys = KeyPair::generate();
    /// let ctx = info(b"app", b"ctx").unwrap();
    /// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
    /// let meta = Envelope::parse(&bytes).unwrap().metadata();
    /// assert_eq!(meta.suite_kind(), SuiteKind::MlKem768);
    /// # }
    /// ```
    pub fn suite_kind(&self) -> SuiteKind {
        SuiteKind::from_id(self.suite)
    }

    /// stable suite name.
    ///
    /// `"mlkem768"` for suite `0x01`, `"xwing"` for suite `0x02` and
    /// `"unknown"` for any other id. the name depends only on the id, not on
    /// which suites this build has compiled in.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "std")]
    /// # {
    /// use wcp_core::{Envelope, KeyPair, info, seal};
    ///
    /// let keys = KeyPair::generate();
    /// let ctx = info(b"app", b"ctx").unwrap();
    /// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
    /// let meta = Envelope::parse(&bytes).unwrap().metadata();
    /// assert_eq!(meta.suite_name(), "mlkem768");
    /// # }
    /// ```
    pub fn suite_name(&self) -> &'static str {
        self.suite_kind().name()
    }

    /// whether the payload and the whole envelope fit within `max`.
    ///
    /// true when both [`payload_len`](Self::payload_len) and
    /// [`total`](Self::total) are at most `max`. structural only, like the
    /// fields: it does not verify anything. no arithmetic is performed, so it
    /// cannot overflow.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "std")]
    /// # {
    /// use wcp_core::{Envelope, KeyPair, info, seal};
    ///
    /// let keys = KeyPair::generate();
    /// let ctx = info(b"app", b"ctx").unwrap();
    /// let bytes = seal(&ctx, keys.public(), b"payload", b"").unwrap();
    /// let meta = Envelope::parse(&bytes).unwrap().metadata();
    /// assert!(meta.fits(bytes.len()));
    /// assert!(!meta.fits(bytes.len() - 1));
    /// assert!(!meta.fits(meta.payload_len)); // total includes the overhead
    /// # }
    /// ```
    pub const fn fits(&self, max: usize) -> bool {
        self.payload_len <= max && self.total <= max
    }
}

pub(crate) fn header(suite: Suite) -> [u8; HEADER_LEN] {
    [VERSION, suite.id()]
}

fn info_len(prefix: &[u8], context: &[u8]) -> Result<usize, Error> {
    // this guard mirrors the total-length check below; either one alone would
    // reject over-long prefixes with the same error (cargo-mutants: both
    // mutants in the prefix check are equivalent, the total check dominates).
    if prefix.len() > u16::MAX as usize {
        return Err(Error::BadLength);
    }
    let len = prefix
        .len()
        .checked_add(context.len())
        .and_then(|n| n.checked_add(2))
        .ok_or(Error::BadLength)?;
    if len > u16::MAX as usize {
        return Err(Error::BadLength);
    }
    Ok(len)
}

/// check that hpke can consume this info string.
pub(crate) fn check_info(info: &[u8]) -> Result<(), Error> {
    if info.len() > u16::MAX as usize {
        return Err(Error::BadLength);
    }
    Ok(())
}

/// write hpke info into a caller-provided buffer.
///
/// # Examples
///
/// ```
/// let mut buf = [0u8; 16];
/// let n = wcp_core::info_into(&mut buf, b"app", b"ctx").unwrap();
/// assert_eq!(&buf[..n], b"\x00\x03appctx");
/// assert!(wcp_core::info_into(&mut [0u8; 2], b"app", b"ctx").is_err());
/// ```
pub fn info_into(buf: &mut [u8], prefix: &[u8], context: &[u8]) -> Result<usize, Error> {
    let len = info_len(prefix, context)?;
    if buf.len() < len {
        return Err(Error::BadLength);
    }
    buf[..2].copy_from_slice(&(prefix.len() as u16).to_be_bytes());
    buf[2..2 + prefix.len()].copy_from_slice(prefix);
    buf[2 + prefix.len()..len].copy_from_slice(context);
    Ok(len)
}

/// build hpke info in a vec.
///
/// returns `bad length` if the prefix is longer than `u16::max` or the
/// result would not fit in a hpke info string.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "alloc")]
/// # {
/// let info = wcp_core::info(b"app", b"ctx").unwrap();
/// assert_eq!(info, b"\x00\x03appctx");
/// assert!(wcp_core::info(&[0; 65536], b"").is_err());
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn info(prefix: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    let len = info_len(prefix, context)?;
    let mut out = alloc::vec![0u8; len];
    let n = info_into(&mut out, prefix, context)?;
    out.truncate(n);
    Ok(out)
}

fn fill_aad<'a>(buf: &'a mut [u8], suite: Suite, aad: &[u8]) -> Result<&'a [u8], Error> {
    if buf.len() != HEADER_LEN + aad.len() {
        return Err(Error::BadLength);
    }
    buf[..HEADER_LEN].copy_from_slice(&header(suite));
    buf[HEADER_LEN..].copy_from_slice(aad);
    Ok(buf)
}

#[cfg(feature = "alloc")]
pub(crate) fn full_aad(suite: Suite, aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + aad.len());
    out.extend_from_slice(&header(suite));
    out.extend_from_slice(aad);
    out
}

#[cfg(feature = "alloc")]
pub(crate) fn frame(suite: Suite, enc: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + enc.len() + ct.len());
    out.extend_from_slice(&header(suite));
    out.extend_from_slice(enc);
    out.extend_from_slice(ct);
    out
}

fn enc_len<K: KemTrait>() -> usize {
    <<K::EncappedKey as Serializable>::OutputSize as Unsigned>::USIZE
}

/// seal into a caller-provided buffer, without allocating.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_inout_base<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    pk: &K::PublicKey,
    pt: &[u8],
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &mut [u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<usize, Error> {
    check_info(info)?;
    let enc_len = enc_len::<K>();
    debug_assert_eq!(
        suite.enc_len(),
        <<K as KemTrait>::EncappedKey as Serializable>::OutputSize::USIZE
    );
    let needed = HEADER_LEN
        .checked_add(enc_len)
        .and_then(|n| n.checked_add(pt.len()))
        .and_then(|n| n.checked_add(TAG_LEN))
        .ok_or(Error::BadLength)?;
    if out.len() < needed {
        return Err(Error::BadLength);
    }
    let full = fill_aad(aad_buf, suite, aad)?;
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<Aead, Kdf, K>(&OpModeS::Base, pk, info, rng)?;

    out[..HEADER_LEN].copy_from_slice(&header(suite));
    let enc_bytes = enc.to_bytes();
    out[HEADER_LEN..HEADER_LEN + enc_len].copy_from_slice(enc_bytes.as_slice());

    let body = HEADER_LEN + enc_len;
    let buffer = hpke::inout::InOutBuf::new(pt, &mut out[body..body + pt.len()])
        .map_err(|_| Error::BadLength)?;
    let tag = match ctx.seal_inout_detached(buffer, full) {
        Ok(tag) => tag,
        Err(e) => {
            // cargo-mutants: the + and * mutants in this slice bound are
            // equivalent here because seal_inout_detached cannot fail after
            // setup_sender_with_rng has succeeded (no reachable Err arm);
            // see the mutant triage notes in CHANGELOG.md.
            out[body..body + pt.len()].zeroize();
            return Err(e.into());
        }
    };
    let tag_bytes = tag.to_bytes();
    out[body + pt.len()..needed].copy_from_slice(tag_bytes.as_slice());
    Ok(needed)
}

/// open into a caller-provided buffer, without allocating.
///
/// on error, any plaintext written to `out` is zeroed, but `out` must still
/// not be used.
#[allow(clippy::too_many_arguments)]
fn open_mode_inout_base<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    sk: &K::PrivateKey,
    mode: &OpModeR<'_, K>,
    env: &Envelope<'_>,
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    // check suite before info, matching Envelope::parse order
    if env.suite() != suite.id() {
        return Err(Error::BadSuite);
    }
    check_info(info)?;
    let payload_len = env.ct().len().saturating_sub(TAG_LEN);
    if env.ct().len() < TAG_LEN || out.len() < payload_len {
        return Err(Error::BadLength);
    }
    let full = fill_aad(aad_buf, suite, aad)?;
    let (body, tag_bytes) = env.ct().split_at(payload_len);
    let tag = <hpke::aead::AeadTag<Aead> as Deserializable>::from_bytes(tag_bytes)?;
    let enc = <K::EncappedKey as Deserializable>::from_bytes(env.enc())?;
    let mut ctx = hpke::setup_receiver::<Aead, Kdf, K>(mode, sk, &enc, info)?;
    let buffer =
        hpke::inout::InOutBuf::new(body, &mut out[..body.len()]).map_err(|_| Error::BadLength)?;
    if ctx.open_inout_detached(buffer, full, &tag).is_err() {
        // hpke leaves the buffer in an unspecified state on failure
        out[..body.len()].zeroize();
        return Err(Error::Crypto);
    }
    Ok(body.len())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn open_inout_base<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    sk: &K::PrivateKey,
    env: &Envelope<'_>,
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    open_mode_inout_base::<K>(suite, info, sk, &OpModeR::Base, env, aad, aad_buf, out)
}

#[cfg(feature = "alloc")]
pub(crate) fn seal_base<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    pk: &K::PublicKey,
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<Vec<u8>, Error> {
    check_info(info)?;
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<Aead, Kdf, K>(&OpModeS::Base, pk, info, rng)?;
    let ct = ctx.seal(pt, &full_aad(suite, aad))?;
    Ok(frame(suite, enc.to_bytes().as_slice(), &ct))
}

#[cfg(feature = "std")]
pub(crate) fn seal_base_sys<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    pk: &K::PublicKey,
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    check_info(info)?;
    let (enc, mut ctx) = hpke::setup_sender::<Aead, Kdf, K>(&OpModeS::Base, pk, info)?;
    let ct = ctx.seal(pt, &full_aad(suite, aad))?;
    Ok(frame(suite, enc.to_bytes().as_slice(), &ct))
}

#[cfg(feature = "alloc")]
pub(crate) fn open_base<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    sk: &K::PrivateKey,
    env: &Envelope<'_>,
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let aad_len = aad.len().checked_add(HEADER_LEN).ok_or(Error::BadLength)?;
    let mut aad_buf = alloc::vec![0u8; aad_len];
    let mut out = alloc::vec![0u8; env.ct().len().saturating_sub(TAG_LEN)];
    match open_mode_inout_base::<K>(
        suite,
        info,
        sk,
        &OpModeR::Base,
        env,
        aad,
        &mut aad_buf,
        &mut out,
    ) {
        Ok(n) => {
            out.truncate(n);
            Ok(out)
        }
        Err(e) => {
            out.zeroize();
            Err(e)
        }
    }
}

pub(crate) fn export_base<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    sk: &K::PrivateKey,
    env: &Envelope<'_>,
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    // check suite before info, matching Envelope::parse order
    if env.suite() != suite.id() {
        return Err(Error::BadSuite);
    }
    check_info(info)?;
    // hpke exports at most u16::MAX bytes; reject before it can touch out.
    if out.len() > u16::MAX as usize {
        return Err(Error::BadLength);
    }
    let enc = <K::EncappedKey as Deserializable>::from_bytes(env.enc())?;
    let recv = hpke::setup_receiver::<Aead, Kdf, K>(&OpModeR::Base, sk, &enc, info)?;
    match recv.export(ctx, out) {
        Ok(()) => Ok(()),
        Err(e) => {
            // hpke may have written part of the secret before failing
            out.zeroize();
            Err(e.into())
        }
    }
}

#[cfg(feature = "alloc")]
fn psk_bundle<'a>(psk: &Psk<'a>) -> Result<hpke::PskBundle<'a>, Error> {
    hpke::PskBundle::new(psk.key, psk.id).map_err(|_| Error::BadPsk)
}

#[cfg(feature = "alloc")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_psk_base<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    pk: &K::PublicKey,
    psk: &Psk<'_>,
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<Vec<u8>, Error> {
    check_info(info)?;
    let bundle = psk_bundle(psk)?;
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<Aead, Kdf, K>(&OpModeS::Psk(bundle), pk, info, rng)?;
    let ct = ctx.seal(pt, &full_aad(suite, aad))?;
    Ok(frame(suite, enc.to_bytes().as_slice(), &ct))
}

#[cfg(feature = "std")]
pub(crate) fn seal_psk_base_sys<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    pk: &K::PublicKey,
    psk: &Psk<'_>,
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    check_info(info)?;
    let bundle = psk_bundle(psk)?;
    let (enc, mut ctx) = hpke::setup_sender::<Aead, Kdf, K>(&OpModeS::Psk(bundle), pk, info)?;
    let ct = ctx.seal(pt, &full_aad(suite, aad))?;
    Ok(frame(suite, enc.to_bytes().as_slice(), &ct))
}

#[cfg(feature = "alloc")]
pub(crate) fn open_psk_base<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    sk: &K::PrivateKey,
    psk: &Psk<'_>,
    env: &Envelope<'_>,
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let bundle = psk_bundle(psk)?;
    let aad_len = aad.len().checked_add(HEADER_LEN).ok_or(Error::BadLength)?;
    let mut aad_buf = alloc::vec![0u8; aad_len];
    let mut out = alloc::vec![0u8; env.ct().len().saturating_sub(TAG_LEN)];
    match open_mode_inout_base::<K>(
        suite,
        info,
        sk,
        &OpModeR::Psk(bundle),
        env,
        aad,
        &mut aad_buf,
        &mut out,
    ) {
        Ok(n) => {
            out.truncate(n);
            Ok(out)
        }
        Err(e) => {
            out.zeroize();
            Err(e)
        }
    }
}

#[cfg(feature = "alloc")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_psk_base<K: KemTrait>(
    suite: Suite,
    info: &[u8],
    sk: &K::PrivateKey,
    psk: &Psk<'_>,
    env: &Envelope<'_>,
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    // check suite before info, matching Envelope::parse order
    if env.suite() != suite.id() {
        return Err(Error::BadSuite);
    }
    check_info(info)?;
    // hpke exports at most u16::MAX bytes; reject before it can touch out.
    if out.len() > u16::MAX as usize {
        return Err(Error::BadLength);
    }
    let bundle = psk_bundle(psk)?;
    let enc = <K::EncappedKey as Deserializable>::from_bytes(env.enc())?;
    let recv = hpke::setup_receiver::<Aead, Kdf, K>(&OpModeR::Psk(bundle), sk, &enc, info)?;
    match recv.export(ctx, out) {
        Ok(()) => Ok(()),
        Err(e) => {
            // hpke may have written part of the secret before failing
            out.zeroize();
            Err(e.into())
        }
    }
}

/// seal into a caller-provided buffer, without allocating.
///
/// `aad_buf` must be exactly `HEADER_LEN + aad.len()`. `out` must be at least
/// `HEADER_LEN + ENC_LEN + pt.len() + TAG_LEN`; the returned length is the
/// written prefix.
///
/// # Errors
///
/// on `Err`, `out` is unspecified and must not be read. any plaintext prefix
/// written so far is zeroized.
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
/// use wcp_core::{ENC_LEN, HEADER_LEN, KeyPair, TAG_LEN, info_into, seal_inout_with_rng};
///
/// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let mut info_buf = [0u8; 32];
/// let n = info_into(&mut info_buf, b"app", b"ctx").unwrap();
/// let mut aad_buf = [0u8; 2];
/// let mut env = [0u8; HEADER_LEN + ENC_LEN + 5 + TAG_LEN];
/// let mut rng = R(0);
/// let len = seal_inout_with_rng(
///     &info_buf[..n], keys.public(), b"hello", b"", &mut aad_buf, &mut env, &mut rng,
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
    seal_inout_base::<Kem>(
        Suite::MlKem768,
        info,
        &pk.hpke()?,
        pt,
        aad,
        aad_buf,
        out,
        rng,
    )
}

/// open into a caller-provided buffer, without allocating.
///
/// `aad_buf` must be exactly `HEADER_LEN + aad.len()`. `out` must be at least
/// `ct.len() - TAG_LEN`, where `ct` is the envelope ciphertext including the
/// tag.
///
/// the private key is expanded before the envelope suite and info are
/// validated, so a malformed key is reported first.
///
/// # Errors
///
/// on `Err`, `out` is unspecified and must not be read. any plaintext prefix
/// written so far is zeroized.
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
/// use wcp_core::{
///     ENC_LEN, HEADER_LEN, KeyPair, TAG_LEN, info_into, open_inout, seal_inout_with_rng,
/// };
///
/// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let mut info_buf = [0u8; 32];
/// let n = info_into(&mut info_buf, b"app", b"ctx").unwrap();
/// let mut aad_buf = [0u8; 2];
/// let mut env = [0u8; HEADER_LEN + ENC_LEN + 5 + TAG_LEN];
/// let mut rng = R(0);
/// let len = seal_inout_with_rng(
///     &info_buf[..n], keys.public(), b"hello", b"", &mut aad_buf, &mut env, &mut rng,
/// ).unwrap();
///
/// let mut out = [0u8; 5];
/// let mut aad_buf = [0u8; 2];
/// let m = open_inout(
///     &info_buf[..n], keys.private(), &env[..len], b"", &mut aad_buf, &mut out,
/// ).unwrap();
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
    open_inout_base::<Kem>(Suite::MlKem768, info, &sk.hpke()?, &env, aad, aad_buf, out)
}

/// seal into a caller-provided buffer, returning the written prefix.
///
/// wraps [`seal_inout_with_rng`]. `aad_buf` must be exactly
/// `HEADER_LEN + aad.len()`, and `out` must be at least
/// `HEADER_LEN + ENC_LEN + pt.len() + TAG_LEN`. the tail of `out` after the
/// returned slice must not be used.
///
/// # Errors
///
/// on `Err`, `out` is unspecified and must not be read. any plaintext prefix
/// written so far is zeroized.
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
/// use wcp_core::{ENC_LEN, HEADER_LEN, KeyPair, TAG_LEN, env::seal_inout_slice};
///
/// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let mut aad_buf = [0u8; HEADER_LEN];
/// let mut env = [0u8; HEADER_LEN + ENC_LEN + 5 + TAG_LEN];
/// let sealed = seal_inout_slice(
///     b"info", keys.public(), b"hello", b"", &mut aad_buf, &mut env, &mut R(0),
/// ).unwrap();
/// assert_eq!(sealed.len(), env.len());
/// ```
pub fn seal_inout_slice<'a>(
    info: &[u8],
    pk: &PublicKey,
    pt: &[u8],
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &'a mut [u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<&'a [u8], Error> {
    let n = seal_inout_with_rng(info, pk, pt, aad, aad_buf, out, rng)?;
    Ok(&out[..n])
}

/// open into a caller-provided buffer, returning the written prefix.
///
/// wraps [`open_inout`]. `aad_buf` must be exactly `HEADER_LEN + aad.len()`,
/// and `out` must be at least `ct.len() - TAG_LEN`, where `ct` is the envelope
/// ciphertext including the tag. the tail of `out` after the returned slice
/// must not be used.
///
/// # Errors
///
/// on `Err`, `out` is unspecified and must not be read. any plaintext prefix
/// written so far is zeroized.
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
/// use wcp_core::{
///     ENC_LEN, HEADER_LEN, KeyPair, TAG_LEN,
///     env::{open_inout_slice, seal_inout_slice},
/// };
///
/// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let mut aad_buf = [0u8; HEADER_LEN];
/// let mut env = [0u8; HEADER_LEN + ENC_LEN + 5 + TAG_LEN];
/// let sealed = seal_inout_slice(
///     b"info", keys.public(), b"hello", b"", &mut aad_buf, &mut env, &mut R(0),
/// ).unwrap();
///
/// let mut out = [0u8; 5];
/// let mut aad_buf = [0u8; HEADER_LEN];
/// let opened = open_inout_slice(
///     b"info", keys.private(), sealed, b"", &mut aad_buf, &mut out,
/// ).unwrap();
/// assert_eq!(opened, b"hello");
/// ```
pub fn open_inout_slice<'a>(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &'a mut [u8],
) -> Result<&'a mut [u8], Error> {
    let n = open_inout(info, sk, bytes, aad, aad_buf, out)?;
    Ok(&mut out[..n])
}

/// seal with caller-provided randomness.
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
/// use wcp_core::{KeyPair, info, seal_with_rng};
///
/// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let ctx = info(b"app", b"ctx").unwrap();
/// let env = seal_with_rng(&ctx, keys.public(), b"payload", b"", &mut R(0)).unwrap();
/// assert!(env.len() > 2);
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn seal_with_rng(
    info: &[u8],
    pk: &PublicKey,
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<Vec<u8>, Error> {
    seal_base::<Kem>(Suite::MlKem768, info, &pk.hpke()?, pt, aad, rng)
}

/// seal with system randomness.
///
/// # Panics
/// Panics if the system rng fails.
///
/// # Examples
///
/// ```
/// use wcp_core::{KeyPair, info, seal};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"ctx").unwrap();
/// let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// assert!(env.len() > 2);
/// ```
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub fn seal(info: &[u8], pk: &PublicKey, pt: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    seal_base_sys::<Kem>(Suite::MlKem768, info, &pk.hpke()?, pt, aad)
}

/// open an envelope.
///
/// the returned plaintext is not wiped on drop. use [`open_owned`] when you
/// want it zeroized automatically.
///
/// `bytes` is attacker-controlled and the output buffer is sized from it.
/// when opening an untrusted envelope, cap it with [`open_capped`], e.g.
/// `open_capped(info, sk, bytes, aad, 16 << 20)`, or pre-check
/// `Envelope::parse(bytes)?.metadata().payload_len <= cap`.
/// [`Metadata::fits`] is not equivalent: it caps the total envelope size as
/// well as the payload.
///
/// the private key is expanded before the envelope suite and info are
/// validated, so a malformed key is reported first.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{KeyPair, info, open, seal};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"ctx").unwrap();
/// let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// assert_eq!(open(&ctx, keys.private(), &env, b"").unwrap(), b"payload");
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn open(info: &[u8], sk: &PrivateKey, bytes: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    open_with_limit(info, sk, bytes, aad, usize::MAX)
}

#[cfg(feature = "alloc")]
fn open_with_limit(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    aad: &[u8],
    max: usize,
) -> Result<Vec<u8>, Error> {
    let env = Envelope::parse(bytes)?;
    if env.metadata().payload_len > max {
        return Err(Error::TooLarge);
    }
    open_base::<Kem>(Suite::MlKem768, info, &sk.hpke()?, &env, aad)
}

/// open an envelope, rejecting it if the plaintext would exceed `max` bytes.
///
/// same as [`open`], but the envelope is rejected with [`Error::TooLarge`]
/// before any allocation or crypto when its implied plaintext length
/// (`ct.len() - TAG_LEN`) is greater than `max`. use this for untrusted input,
/// with a cap you chose, e.g. `16 << 20` for 16 MiB.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Error, KeyPair, info, open_capped, seal};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"ctx").unwrap();
/// let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// assert_eq!(open_capped(&ctx, keys.private(), &env, b"", 1 << 20).unwrap(), b"payload");
/// assert_eq!(
///     open_capped(&ctx, keys.private(), &env, b"", 3),
///     Err(Error::TooLarge),
/// );
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn open_capped(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    aad: &[u8],
    max: usize,
) -> Result<Vec<u8>, Error> {
    open_with_limit(info, sk, bytes, aad, max)
}

/// open an envelope, requiring an exact plaintext length.
///
/// same as [`open`], but the envelope is rejected with [`Error::BadLength`]
/// before any allocation or crypto unless its implied plaintext length
/// (`ct.len() - TAG_LEN`) is exactly `size`. a shorter or a longer envelope is
/// rejected the same way; this is an exact-size check, not a cap, so
/// [`Error::TooLarge`] is never returned.
///
/// the private key is expanded before the envelope suite and info are
/// validated, so a malformed key is reported first.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Error, KeyPair, info, open_exact, seal};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"ctx").unwrap();
/// let env = seal(&ctx, keys.public(), b"payload", b"").unwrap();
/// assert_eq!(open_exact(&ctx, keys.private(), &env, b"", 7).unwrap(), b"payload");
/// assert_eq!(open_exact(&ctx, keys.private(), &env, b"", 6), Err(Error::BadLength));
/// assert_eq!(open_exact(&ctx, keys.private(), &env, b"", 8), Err(Error::BadLength));
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn open_exact(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    aad: &[u8],
    size: usize,
) -> Result<Vec<u8>, Error> {
    let env = Envelope::parse(bytes)?;
    if env.metadata().payload_len != size {
        return Err(Error::BadLength);
    }
    open_base::<Kem>(Suite::MlKem768, info, &sk.hpke()?, &env, aad)
}

/// open an envelope into a plaintext buffer that wipes itself on drop.
///
/// wraps [`open`]; the plaintext is zeroized when the returned value is
/// dropped, so callers do not have to remember to wipe it.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{KeyPair, info, open_owned, seal};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"ctx").unwrap();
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

/// pre-shared key and its id.
///
/// borrows the key and id and never wipes them. keep the key in a
/// [`Zeroizing`] buffer that outlives the psk, build the psk as late as
/// possible and never retain copies of the key.
///
/// `Debug` redacts the key but prints the id.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "alloc")]
/// # {
/// use wcp_core::Psk;
///
/// let psk = Psk::new(&[0x42; 32], b"device-1").unwrap();
/// assert_eq!(psk.key(), &[0x42; 32]);
/// assert_eq!(psk.id(), b"device-1");
/// assert!(Psk::new(&[0x42; 32], b"").is_err());
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[derive(Clone, Copy)]
pub struct Psk<'a> {
    key: &'a [u8],
    id: &'a [u8],
}

#[cfg(feature = "alloc")]
impl<'a> Psk<'a> {
    /// build a psk bundle.
    ///
    /// key and id must be non-empty, the key must be at least 32 bytes, and
    /// both must fit a hpke psk bundle; otherwise this returns
    /// [`Error::BadPsk`]. a key or id longer than `u16::MAX` returns
    /// [`Error::BadLength`]. the length check runs first, so it wins even when
    /// the other field is empty or too short. use the base api when you do not
    /// want a psk.
    pub fn new(key: &'a [u8], id: &'a [u8]) -> Result<Self, Error> {
        if key.len() > u16::MAX as usize || id.len() > u16::MAX as usize {
            return Err(Error::BadLength);
        }
        hpke::PskBundle::new(key, id).map_err(|_| Error::BadPsk)?;
        if key.len() < 32 {
            return Err(Error::BadPsk);
        }
        Ok(Self { key, id })
    }

    /// secret key material.
    pub fn key(&self) -> &'a [u8] {
        self.key
    }

    /// psk identifier, bound into the key schedule.
    pub fn id(&self) -> &'a [u8] {
        self.id
    }
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for Psk<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Psk")
            .field("id", &self.id)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// owned pre-shared key and its id.
///
/// copies both inputs into zeroizing buffers, wiped on drop. use
/// [`as_psk`](Self::as_psk) to borrow them for seal/open calls; there is no
/// `Clone`.
///
/// `Debug` redacts both fields, printing lengths only.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "alloc")]
/// # {
/// use wcp_core::OwnedPsk;
///
/// let owned = OwnedPsk::new(&[0x42; 32], b"device-1").unwrap();
/// assert_eq!(owned.key(), &[0x42; 32]);
/// assert_eq!(owned.id(), b"device-1");
/// assert_eq!(owned.as_psk().key(), owned.key());
/// assert!(OwnedPsk::new(&[0x42; 32], b"").is_err());
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub struct OwnedPsk {
    key: Zeroizing<Vec<u8>>,
    id: Zeroizing<Vec<u8>>,
}

#[cfg(feature = "alloc")]
impl OwnedPsk {
    /// copy a psk key and id into owned zeroizing buffers.
    ///
    /// same validation as [`Psk::new`]: key and id must be non-empty, the key
    /// must be at least 32 bytes, and both must fit a hpke psk bundle;
    /// otherwise [`Error::BadPsk`]. a key or id longer than `u16::MAX` is
    /// [`Error::BadLength`], checked first.
    pub fn new(key: &[u8], id: &[u8]) -> Result<Self, Error> {
        Psk::new(key, id)?;
        Ok(Self {
            key: Zeroizing::new(key.to_vec()),
            id: Zeroizing::new(id.to_vec()),
        })
    }

    /// borrow the owned buffers as a [`Psk`].
    pub fn as_psk(&self) -> Psk<'_> {
        Psk {
            key: self.key.as_slice(),
            id: self.id.as_slice(),
        }
    }

    /// secret key material.
    pub fn key(&self) -> &[u8] {
        self.key.as_slice()
    }

    /// psk identifier, bound into the key schedule.
    pub fn id(&self) -> &[u8] {
        self.id.as_slice()
    }
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for OwnedPsk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnedPsk")
            .field("key_len", &self.key.len())
            .field("id_len", &self.id.len())
            .finish()
    }
}

/// seal with a pre-shared key and caller-provided randomness.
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
/// use wcp_core::{KeyPair, Psk, info, seal_psk_with_rng};
///
/// let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"psk").unwrap();
/// let env = seal_psk_with_rng(&ctx, keys.public(), &psk, b"payload", b"", &mut R(0)).unwrap();
/// assert!(env.len() > 2);
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn seal_psk_with_rng(
    info: &[u8],
    pk: &PublicKey,
    psk: &Psk<'_>,
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<Vec<u8>, Error> {
    seal_psk_base::<Kem>(Suite::MlKem768, info, &pk.hpke()?, psk, pt, aad, rng)
}

/// seal with a pre-shared key and system randomness.
///
/// # Panics
/// Panics if the system rng fails.
///
/// # Examples
///
/// ```
/// use wcp_core::{KeyPair, Psk, info, seal_psk};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// assert!(env.len() > 2);
/// ```
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub fn seal_psk(
    info: &[u8],
    pk: &PublicKey,
    psk: &Psk<'_>,
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_psk_base_sys::<Kem>(Suite::MlKem768, info, &pk.hpke()?, psk, pt, aad)
}

/// open a psk envelope.
///
/// the returned plaintext is not wiped on drop. use [`open_psk_owned`] when
/// you want it zeroized automatically.
///
/// `bytes` is attacker-controlled and the output buffer is sized from it.
/// when opening an untrusted envelope, cap it with [`open_psk_capped`], e.g.
/// `open_psk_capped(info, sk, psk, bytes, aad, 16 << 20)`, or pre-check
/// `Envelope::parse(bytes)?.metadata().payload_len <= cap`.
/// [`Metadata::fits`] is not equivalent: it caps the total envelope size as
/// well as the payload.
///
/// the private key is expanded before the envelope suite and info are
/// validated, so a malformed key is reported first.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{KeyPair, Psk, info, open_psk, seal_psk};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// assert_eq!(open_psk(&ctx, keys.private(), &psk, &env, b"").unwrap(), b"payload");
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn open_psk(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    open_psk_with_limit(info, sk, psk, bytes, aad, usize::MAX)
}

#[cfg(feature = "alloc")]
fn open_psk_with_limit(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    aad: &[u8],
    max: usize,
) -> Result<Vec<u8>, Error> {
    let env = Envelope::parse(bytes)?;
    if env.metadata().payload_len > max {
        return Err(Error::TooLarge);
    }
    open_psk_base::<Kem>(Suite::MlKem768, info, &sk.hpke()?, psk, &env, aad)
}

/// open a psk envelope, rejecting it if the plaintext would exceed `max` bytes.
///
/// same as [`open_psk`], but the envelope is rejected with [`Error::TooLarge`]
/// before any allocation or crypto when its implied plaintext length
/// (`ct.len() - TAG_LEN`) is greater than `max`.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Error, KeyPair, Psk, info, open_psk_capped, seal_psk};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// assert_eq!(
///     open_psk_capped(&ctx, keys.private(), &psk, &env, b"", 1 << 20).unwrap(),
///     b"payload",
/// );
/// assert_eq!(
///     open_psk_capped(&ctx, keys.private(), &psk, &env, b"", 3),
///     Err(Error::TooLarge),
/// );
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn open_psk_capped(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    aad: &[u8],
    max: usize,
) -> Result<Vec<u8>, Error> {
    open_psk_with_limit(info, sk, psk, bytes, aad, max)
}

/// open a psk envelope, requiring an exact plaintext length.
///
/// same as [`open_psk`], but the envelope is rejected with [`Error::BadLength`]
/// before any allocation or crypto unless its implied plaintext length
/// (`ct.len() - TAG_LEN`) is exactly `size`. a shorter or a longer envelope is
/// rejected the same way; this is an exact-size check, not a cap.
///
/// the private key is expanded before the envelope suite and info are
/// validated, so a malformed key is reported first.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{Error, KeyPair, Psk, info, open_psk_exact, seal_psk};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// assert_eq!(open_psk_exact(&ctx, keys.private(), &psk, &env, b"", 7).unwrap(), b"payload");
/// assert_eq!(
///     open_psk_exact(&ctx, keys.private(), &psk, &env, b"", 6),
///     Err(Error::BadLength),
/// );
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn open_psk_exact(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    aad: &[u8],
    size: usize,
) -> Result<Vec<u8>, Error> {
    let env = Envelope::parse(bytes)?;
    if env.metadata().payload_len != size {
        return Err(Error::BadLength);
    }
    open_psk_base::<Kem>(Suite::MlKem768, info, &sk.hpke()?, psk, &env, aad)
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
/// use wcp_core::{KeyPair, Psk, info, open_psk_owned, seal_psk};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"psk").unwrap();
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

/// export a secret from a base-mode envelope.
///
/// the hpke exporter does not authenticate the ciphertext: this ignores `aad`
/// and accepts tampered envelopes. for untrusted input use
/// [`export_authenticated`], which opens first, or call [`open`] yourself.
///
/// because `aad` is ignored, the caller's exporter `ctx` must bind the mode
/// (base vs psk) and the suite whenever a key or context is shared across
/// them.
///
/// this uses base mode only; use [`export_psk`] for psk envelopes.
///
/// the private key is expanded before the envelope suite and info are
/// validated, so a malformed key is reported first.
///
/// # Errors
///
/// on `Err`, `out` must not be used. it is untouched when the call is rejected
/// before exporting (bad envelope, bad key, or `out` longer than `u16::MAX`),
/// and zeroed when the hpke exporter fails, since it may have written part of
/// the secret.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{KeyPair, export, info, seal};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"ctx").unwrap();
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
    export_base::<Kem>(Suite::MlKem768, info, &sk.hpke()?, &env, ctx, out)
}

/// export a secret from a base-mode envelope after authenticating it.
///
/// [`export`] does not authenticate the envelope: a tampered one silently
/// yields a different secret. this variant closes that gap by first opening
/// the envelope with [`open_owned`] (aad `b""`) and dropping the zeroized
/// plaintext, then calling [`export`]. the cost is one extra open.
///
/// use [`export`] directly when you have already opened the envelope, to
/// avoid opening it twice.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{KeyPair, export_authenticated, info, seal};
///
/// let keys = KeyPair::generate();
/// let ctx = info(b"app", b"ctx").unwrap();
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

/// export a secret from a psk envelope.
///
/// like [`export`], the hpke exporter does not authenticate the ciphertext: it
/// ignores `aad` and does not check the psk. for untrusted input use
/// [`export_psk_authenticated`], which opens first.
///
/// because `aad` is ignored, the caller's exporter `ctx` must bind the mode
/// (psk vs base, including the psk id) and the suite whenever a key or context
/// is shared across them.
///
/// the private key is expanded before the envelope suite and info are
/// validated, so a malformed key is reported first.
///
/// # Errors
///
/// on `Err`, `out` must not be used. it is untouched when the call is rejected
/// before exporting (bad envelope, bad key, or `out` longer than `u16::MAX`),
/// and zeroed when the hpke exporter fails, since it may have written part of
/// the secret.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "std")]
/// # {
/// use wcp_core::{KeyPair, Psk, export_psk, info, seal_psk};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"psk").unwrap();
/// let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"").unwrap();
/// let mut secret = [0u8; 32];
/// export_psk(&ctx, keys.private(), &psk, &env, b"export", &mut secret).unwrap();
/// # }
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn export_psk(
    info: &[u8],
    sk: &PrivateKey,
    psk: &Psk<'_>,
    bytes: &[u8],
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let env = Envelope::parse(bytes)?;
    export_psk_base::<Kem>(Suite::MlKem768, info, &sk.hpke()?, psk, &env, ctx, out)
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
/// use wcp_core::{KeyPair, Psk, export_psk_authenticated, info, seal_psk};
///
/// let keys = KeyPair::generate();
/// let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
/// let ctx = info(b"app", b"psk").unwrap();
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
