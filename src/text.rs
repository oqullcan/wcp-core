//! optional bech32 text encoding for keys.
//!
//! keys encode as bech32 (bip-173) strings: `wcp1...` for a public key and
//! `WCP-SECRET-KEY-1...` for a private key. the payload is one format-version
//! byte, one suite byte, then the raw key bytes (the public key, or the
//! private seed). raw bytes stay canonical; this module is a display and
//! input format only.
//!
//! the bip-173 90-character limit is not enforced: a post-quantum public key
//! needs about 1900 characters. the bip-173 error-detection guarantee is
//! therefore not claimed for such long strings; the bch code is designed
//! around bounded lengths and its guarantees weaken far beyond them. treat
//! the checksum as a typo guard, not as authentication. what makes decoding
//! safe is the exact decoded length, the format version, the suite byte and
//! the key's own structural validation, all checked after the checksum.
//!
//! decoding is strict: case must be canonical and uniform (lowercase for a
//! public key, uppercase for a secret key), the separator is the last `1`,
//! the checksum must be the bech32 (not bech32m) one, and the prefix,
//! version, suite and length must all match exactly. a key line longer than
//! 4096 bytes is rejected as `bad length` before decoding.

use alloc::string::String;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, PrivateKey, PublicKey};

#[cfg(feature = "hybrid-inout")]
use crate::hybrid;

/// bech32 charset.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// lowercase public key prefix.
const HRP_PUBLIC: &str = "wcp";

/// lowercase private key prefix, up to the separator.
const HRP_SECRET: &str = "wcp-secret-key-";

/// payload format version.
const FORMAT_VERSION: u8 = 0x01;

/// bech32 generator coefficients.
const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

/// bech32 checksum constant.
const BECH32_CONST: u32 = 1;

/// bech32m checksum constant, used only by the primitive tests.
#[cfg(test)]
const BECH32M_CONST: u32 = 0x2bc8_30a3;

/// longest key text accepted by decoding.
///
/// a key line is a few kib at most. this bounds the work done before any
/// field is checked.
const MAX_TEXT_LEN: usize = 4096;

/// longest multi-key text file accepted by [`parse_many`], in bytes.
const MAX_TEXT_FILE_LEN: usize = 64 * 1024;

/// abbreviation threshold, in characters.
const ABBREVIATE_MAX: usize = 60;

/// leading characters kept when abbreviating.
const ABBREVIATE_HEAD: usize = 40;

/// trailing characters kept when abbreviating.
const ABBREVIATE_TAIL: usize = 10;

/// write `value` to `out`, eliding its middle when it is longer than 60
/// characters.
///
/// keeps 40 leading and 10 trailing characters with `[...]` in between, for
/// showing long key material. works on `char` boundaries, never byte offsets,
/// so multi-byte text is never split. short values are written unchanged.
pub fn abbreviate(value: &str, out: &mut impl core::fmt::Write) -> core::fmt::Result {
    if value.chars().count() <= ABBREVIATE_MAX {
        return out.write_str(value);
    }
    let head_end = value
        .char_indices()
        .nth(ABBREVIATE_HEAD)
        .map_or(value.len(), |(i, _)| i);
    let tail_start = value
        .char_indices()
        .rev()
        .nth(ABBREVIATE_TAIL - 1)
        .map_or(0, |(i, _)| i);
    out.write_str(&value[..head_end])?;
    out.write_str("[...]")?;
    out.write_str(&value[tail_start..])
}

/// key kind, selects the expected raw length and text case.
#[derive(Clone, Copy)]
enum Kind {
    Public,
    Private,
}

impl Kind {
    /// canonical text case: secret keys are uppercase.
    fn upper(self) -> bool {
        matches!(self, Kind::Private)
    }
}

/// advance the bech32 checksum by one 5-bit value.
fn polymod_step(chk: u32, value: u8) -> u32 {
    let top = chk >> 25;
    let mut next = ((chk & 0x1ff_ffff) << 5) ^ u32::from(value);
    for (i, g) in GEN.iter().enumerate() {
        if (top >> i) & 1 == 1 {
            next ^= g;
        }
    }
    next
}

/// checksum state after the expanded human-readable part.
fn polymod_hrp(hrp: &str) -> u32 {
    let mut chk = 1u32;
    for b in hrp.bytes().map(|b| b.to_ascii_lowercase()) {
        chk = polymod_step(chk, b >> 5);
    }
    chk = polymod_step(chk, 0);
    for b in hrp.bytes().map(|b| b.to_ascii_lowercase()) {
        chk = polymod_step(chk, b & 31);
    }
    chk
}

/// 5-bit value of a charset byte, case-insensitive.
fn charset_value(b: u8) -> Option<u8> {
    let b = b.to_ascii_lowercase();
    CHARSET.iter().position(|&c| c == b).map(|i| i as u8)
}

/// checksum constant of a complete string, or none on an invalid character.
fn checksum_constant(hrp: &str, data: &str) -> Option<u32> {
    let mut chk = polymod_hrp(hrp);
    for b in data.bytes() {
        chk = polymod_step(chk, charset_value(b)?);
    }
    Some(chk)
}

/// number of 5-bit groups for `bytes` payload bytes.
fn group_count(bytes: usize) -> usize {
    bytes.saturating_mul(8).div_ceil(5)
}

/// payload bytes for `groups` 5-bit groups, or none on invalid padding.
fn decoded_len(groups: usize) -> Option<usize> {
    let bits = groups.checked_mul(5)?;
    if bits % 8 >= 5 {
        return None;
    }
    Some(bits / 8)
}

/// decode 5-bit groups to bytes, skipping the first `skip` bytes.
///
/// writes at most `out.len()` bytes but always validates the whole input.
/// returns the total decoded byte count.
fn convert(groups: &str, skip: usize, out: &mut [u8]) -> Result<usize, Error> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut index = 0usize;
    for b in groups.bytes() {
        let Some(value) = charset_value(b) else {
            acc.zeroize();
            return Err(Error::BadKey);
        };
        acc = (acc << 5) | u32::from(value);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            let byte = ((acc >> bits) & 0xff) as u8;
            if index >= skip {
                let slot = index - skip;
                if slot < out.len() {
                    out[slot] = byte;
                }
            }
            index += 1;
        }
    }
    let padding_ok = bits < 5 && (acc & ((1 << bits) - 1)) == 0;
    acc.zeroize();
    if !padding_ok {
        return Err(Error::BadKey);
    }
    Ok(index)
}

/// expected raw key length for a suite and kind.
fn key_len(kind: Kind, suite: u8) -> Result<usize, Error> {
    let (public, private) = match crate::Suite::from_id(suite) {
        Some(crate::Suite::MlKem768) => (crate::PUBLIC_LEN, crate::PRIVATE_SEED_LEN),
        #[cfg(feature = "hybrid-inout")]
        Some(crate::Suite::XWing) => (hybrid::PUBLIC_LEN, hybrid::PRIVATE_SEED_LEN),
        None => return Err(Error::BadSuite),
    };
    Ok(match kind {
        Kind::Public => public,
        Kind::Private => private,
    })
}

/// encode a payload into `out`, returning the text length.
fn encode_into(hrp: &str, payload: &[u8], upper: bool, out: &mut [u8]) -> Result<usize, Error> {
    let groups = group_count(payload.len());
    let total = hrp.len() + 1 + groups + 6;
    if out.len() < total {
        return Err(Error::BadLength);
    }

    let mut n = 0usize;
    for b in hrp.bytes() {
        out[n] = if upper { b.to_ascii_uppercase() } else { b };
        n += 1;
    }
    out[n] = b'1';
    n += 1;
    let start = n;

    let mut acc = 0u32;
    let mut bits = 0u32;
    for &b in payload {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let c = CHARSET[((acc >> bits) & 31) as usize];
            out[n] = if upper { c.to_ascii_uppercase() } else { c };
            n += 1;
        }
    }
    if bits > 0 {
        let c = CHARSET[((acc << (5 - bits)) & 31) as usize];
        out[n] = if upper { c.to_ascii_uppercase() } else { c };
        n += 1;
    }
    acc.zeroize();
    debug_assert_eq!(n - start, groups);

    let mut chk = polymod_hrp(hrp);
    for &c in &out[start..n] {
        chk = polymod_step(chk, charset_value(c).expect("charset byte"));
    }
    for _ in 0..6 {
        chk = polymod_step(chk, 0);
    }
    let m = chk ^ BECH32_CONST;
    for i in 0..6 {
        let value = ((m >> (5 * (5 - i))) & 31) as usize;
        let c = CHARSET[value];
        out[n] = if upper { c.to_ascii_uppercase() } else { c };
        n += 1;
    }
    Ok(n)
}

/// validated header of a key line.
///
/// checks the length cap, ascii, canonical case, prefix, checksum and padding,
/// then returns the payload length, its first two bytes and the data groups.
/// writes no key bytes.
fn decode_header<'a>(
    text: &'a str,
    hrp: &str,
    kind: Kind,
) -> Result<(usize, [u8; 2], &'a str), Error> {
    if text.len() > MAX_TEXT_LEN {
        return Err(Error::BadLength);
    }
    if !text.is_ascii() {
        return Err(Error::BadKey);
    }

    let mut has_lower = false;
    let mut has_upper = false;
    for b in text.bytes() {
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    // canonical case per kind, which also rules out mixed case.
    let upper = kind.upper();
    if (upper && has_lower) || (!upper && has_upper) {
        return Err(Error::BadKey);
    }

    let sep = text.rfind('1').ok_or(Error::BadKey)?;
    let got_hrp = &text[..sep];
    let data = &text[sep + 1..];
    let hrp_ok = got_hrp.len() == hrp.len()
        && got_hrp.bytes().zip(hrp.bytes()).all(|(got, want)| {
            got == if upper {
                want.to_ascii_uppercase()
            } else {
                want
            }
        });
    if got_hrp.is_empty() || !hrp_ok {
        return Err(Error::BadKey);
    }
    if data.len() < 6 || checksum_constant(got_hrp, data) != Some(BECH32_CONST) {
        return Err(Error::BadKey);
    }

    let groups = &data[..data.len() - 6];
    let payload_len = decoded_len(groups.len()).ok_or(Error::BadKey)?;
    // validate the trailing padding bits before writing any byte: convert
    // always validates the whole input and writes nothing into an empty slice.
    if convert(groups, 0, &mut [])? != payload_len {
        return Err(Error::BadKey);
    }

    // read only the header before checking version, suite and length.
    let mut head = [0u8; 2];
    let head_len = payload_len.min(2);
    convert(groups, 0, &mut head[..head_len])?;
    Ok((payload_len, head, groups))
}

/// decode text into `out`, checking every field before writing key bytes.
fn decode(text: &str, hrp: &str, kind: Kind, expected: usize, out: &mut [u8]) -> Result<(), Error> {
    if out.len() < expected {
        return Err(Error::BadLength);
    }
    let (payload_len, head, groups) = decode_header(text, hrp, kind)?;

    // error precedence: length bounds first, so a short payload is always
    // `bad length`, never `bad version` or `bad suite`.
    if payload_len < 2 {
        return Err(Error::BadLength);
    }
    if head[0] != FORMAT_VERSION {
        return Err(Error::BadVersion);
    }
    let len = key_len(kind, head[1])?;
    if len != expected || payload_len != 2 + expected {
        return Err(Error::BadLength);
    }

    convert(groups, 2, out)?;
    Ok(())
}

macro_rules! key_text {
    ($ty:ty, $hrp:expr, $kind:expr, $suite:expr, $len:expr, $bytes:ident, $parse:ident, $upper:expr) => {
        impl $ty {
            /// encode this key as text.
            pub fn to_text(&self) -> String {
                let mut payload = Zeroizing::new([0u8; 2 + $len]);
                payload[0] = FORMAT_VERSION;
                payload[1] = $suite;
                payload[2..].copy_from_slice(self.$bytes());
                let total = $hrp.len() + 1 + group_count(payload.len()) + 6;
                let mut out = alloc::vec![0u8; total];
                let n = encode_into($hrp, &payload[..], $upper, &mut out)
                    .expect("buffer is exactly sized");
                debug_assert_eq!(n, total);
                String::from_utf8(out).expect("ascii")
            }

            /// encode this key into `out`, without allocating.
            ///
            /// returns the text length. `out` must hold
            /// [`to_text`](Self::to_text)'s length, else `bad length`.
            ///
            /// for a secret key the written text contains the seed: wipe `out`
            /// after use, or prefer `to_text_secret`.
            pub fn to_text_into(&self, out: &mut [u8]) -> Result<usize, Error> {
                let mut payload = Zeroizing::new([0u8; 2 + $len]);
                payload[0] = FORMAT_VERSION;
                payload[1] = $suite;
                payload[2..].copy_from_slice(self.$bytes());
                encode_into($hrp, &payload[..], $upper, out)
            }

            /// decode a key from text.
            ///
            /// text longer than 4096 bytes is rejected as `bad length` before
            /// decoding. the key bytes are validated by the key type's byte
            /// parser.
            pub fn from_text(text: &str) -> Result<Self, Error> {
                let mut key = [0u8; $len];
                let parsed = decode(text, $hrp, $kind, $len, &mut key)
                    .and_then(|()| Self::$parse(&key));
                key.zeroize();
                parsed
            }

            /// decode a key from text into `out`, without allocating.
            ///
            /// writes the raw key bytes (the public key, or the private seed)
            /// and returns their length. `out` must be at least that long.
            /// text longer than 4096 bytes is rejected as `bad length`.
            /// unlike [`from_text`](Self::from_text) this does not run the
            /// key's own validation; the caller owns the bytes, and should
            /// zeroize a seed. on error, the key-length prefix of `out` is
            /// zeroized.
            pub fn from_text_into(text: &str, out: &mut [u8]) -> Result<usize, Error> {
                match decode(text, $hrp, $kind, $len, out) {
                    Ok(()) => Ok($len),
                    Err(err) => {
                        let n = $len.min(out.len());
                        out[..n].zeroize();
                        Err(err)
                    }
                }
            }
        }
    };
}

key_text!(
    PublicKey,
    HRP_PUBLIC,
    Kind::Public,
    crate::SUITE,
    crate::PUBLIC_LEN,
    as_bytes,
    from_bytes,
    false
);
key_text!(
    PrivateKey,
    HRP_SECRET,
    Kind::Private,
    crate::SUITE,
    crate::PRIVATE_SEED_LEN,
    as_seed,
    from_seed,
    true
);

#[cfg(feature = "hybrid-inout")]
key_text!(
    hybrid::PublicKey,
    HRP_PUBLIC,
    Kind::Public,
    hybrid::SUITE,
    hybrid::PUBLIC_LEN,
    as_bytes,
    from_bytes,
    false
);
#[cfg(feature = "hybrid-inout")]
key_text!(
    hybrid::PrivateKey,
    HRP_SECRET,
    Kind::Private,
    hybrid::SUITE,
    hybrid::PRIVATE_SEED_LEN,
    as_seed,
    from_seed,
    true
);

impl PrivateKey {
    /// encode this key as text in a buffer that is zeroized on drop.
    ///
    /// the value is the same as [`to_text`](Self::to_text). prefer this form
    /// when the encoded key may sit in memory: the returned string is wiped
    /// when dropped.
    pub fn to_text_secret(&self) -> Zeroizing<String> {
        Zeroizing::new(self.to_text())
    }
}

#[cfg(feature = "hybrid-inout")]
impl hybrid::PrivateKey {
    /// encode this key as text in a buffer that is zeroized on drop.
    ///
    /// the value is the same as [`to_text`](Self::to_text). prefer this form
    /// when the encoded key may sit in memory: the returned string is wiped
    /// when dropped.
    pub fn to_text_secret(&self) -> Zeroizing<String> {
        Zeroizing::new(self.to_text())
    }
}

/// a key parsed from a multi-key text file.
// the public key is much larger than the seed; boxing would just move the
// bytes to the heap and add indirection to every parsed key.
#[allow(clippy::large_enum_variant)]
pub enum TextKey {
    /// a public key.
    Public(PublicKey),
    /// a private (secret) key.
    Secret(PrivateKey),
}

/// parse one key line, choosing the kind by its canonical case.
///
/// handles suite 1 only: a line with another suite is `bad suite`.
fn parse_line(line: &str) -> Result<TextKey, Error> {
    let (kind, hrp) = if line
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_uppercase())
    {
        (Kind::Private, HRP_SECRET)
    } else {
        (Kind::Public, HRP_PUBLIC)
    };
    let (payload_len, head, _) = decode_header(line, hrp, kind)?;
    if payload_len < 2 {
        return Err(Error::BadLength);
    }
    if head[1] != crate::SUITE {
        return Err(Error::BadSuite);
    }
    match kind {
        Kind::Private => PrivateKey::from_text(line).map(TextKey::Secret),
        Kind::Public => PublicKey::from_text(line).map(TextKey::Public),
    }
}

/// shared body of [`parse_many`] and [`parse_many_at`].
fn parse_many_inner(input: &str) -> Result<Vec<TextKey>, (usize, Error)> {
    if input.len() > MAX_TEXT_FILE_LEN {
        return Err((0, Error::BadLength));
    }
    let mut keys = Vec::new();
    for (index, line) in input.lines().enumerate() {
        let number = index + 1;
        if line.len() > MAX_TEXT_LEN {
            return Err((number, Error::BadLength));
        }
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let key = parse_line(line).map_err(|err| (number, err))?;
        keys.push(key);
    }
    if keys.is_empty() {
        return Err((0, Error::BadKey));
    }
    Ok(keys)
}

/// parse a multi-key text file.
///
/// one key per line: public keys in their canonical lowercase form, secret
/// keys in their canonical uppercase form. whitespace-only lines and lines
/// whose first byte is `#` are skipped. CRLF line endings are accepted.
///
/// only suite-1 keys are handled; a line with another suite is `bad suite`.
///
/// the input may be at most 64 KiB and each line at most 4096 bytes. an empty
/// result is rejected. parsing stops at the first bad line; because [`Error`]
/// does not carry a line number, use [`parse_many_at`] to get it.
pub fn parse_many(input: &str) -> Result<Vec<TextKey>, Error> {
    parse_many_inner(input).map_err(|(_, err)| err)
}

/// parse a multi-key text file, reporting the failing line.
///
/// behaves like [`parse_many`], but an error carries the 1-based line number
/// as `(line, error)`. line `0` means the whole input: the 64 KiB input cap,
/// or an empty result.
pub fn parse_many_at(input: &str) -> Result<Vec<TextKey>, (usize, Error)> {
    parse_many_inner(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec::Vec;

    fn constant(s: &str) -> Option<u32> {
        let sep = s.rfind('1')?;
        let hrp = &s[..sep];
        let data = &s[sep + 1..];
        if hrp.is_empty() || data.len() < 6 {
            return None;
        }
        checksum_constant(hrp, data)
    }

    fn encode(hrp: &str, payload: &[u8], upper: bool) -> String {
        let total = hrp.len() + 1 + group_count(payload.len()) + 6;
        let mut out = alloc::vec![0u8; total];
        let n = encode_into(hrp, payload, upper, &mut out).unwrap();
        assert_eq!(n, total);
        String::from_utf8(out).unwrap()
    }

    // encode raw 5-bit groups, so a test can set non-zero padding bits.
    fn encode_groups(hrp: &str, groups: &[u8], upper: bool) -> String {
        let mut chk = polymod_hrp(hrp);
        let mut data = Vec::new();
        for &g in groups {
            chk = polymod_step(chk, g);
            data.push(CHARSET[g as usize]);
        }
        for _ in 0..6 {
            chk = polymod_step(chk, 0);
        }
        let m = chk ^ BECH32_CONST;
        for i in 0..6 {
            data.push(CHARSET[((m >> (5 * (5 - i))) & 31) as usize]);
        }
        if upper {
            data.make_ascii_uppercase();
        }
        let hrp = if upper {
            hrp.to_ascii_uppercase()
        } else {
            String::from(hrp)
        };
        format!("{hrp}1{}", String::from_utf8(data).unwrap())
    }

    // bip-173 valid bech32 vectors.
    #[test]
    fn bip173_valid() {
        for s in [
            "A12UEL5L",
            "a12uel5l",
            "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
            "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
            "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
            "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
            "?1ezyfcl",
        ] {
            assert_eq!(constant(s), Some(BECH32_CONST), "{s}");
        }
    }

    // bip-350 valid bech32m vectors. none is valid bech32.
    #[test]
    fn bip350_valid() {
        for s in [
            "A1LQFN3A",
            "a1lqfn3a",
            "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
            "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
            "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
            "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
            "?1v759aa",
        ] {
            assert_eq!(constant(s), Some(BECH32M_CONST), "{s}");
        }
        for s in ["A12UEL5L", "a12uel5l", "?1ezyfcl"] {
            assert_ne!(constant(s), Some(BECH32M_CONST), "{s}");
        }
    }

    // bip-173 and bip-350 invalid vectors (ascii subset).
    #[test]
    fn invalid_vectors() {
        for s in [
            "pzry9x0s0muk",
            "1pzry9x0s0muk",
            "x1b4n0q5v",
            "li1dgmt3",
            "de1lg7wt\u{ff}",
            "A1G7SGD8",
            "10a06t8",
            "1qzzfhee",
            "qyrz8wqd2c9m",
            "1qyrz8wqd2c9m",
            "y1b0jsk6g",
            "lt1igcx5c0",
            "in1muywd",
            "mm1crxm3i",
            "au1s5cgom",
            "M1VUXWEZ",
            "16plkw9",
            "1p2gdwpf",
        ] {
            let c = constant(s);
            assert!(c != Some(BECH32_CONST) && c != Some(BECH32M_CONST), "{s}");
        }
    }

    // bip-173's 91-character vector is rejected only for exceeding the
    // 90-character limit (bitcoin/bips issue 453), not for a bad checksum.
    // the primitive has no limit: a pq key needs about 1900 characters.
    #[test]
    fn bip173_long_vector() {
        let s = "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx";
        assert_eq!(s.len(), 91);
        assert_eq!(constant(s), Some(BECH32_CONST));
    }

    // the primitive keeps working far past the 90-character limit.
    #[test]
    fn long_payload_roundtrip() {
        let payload: Vec<u8> = (0..1186usize).map(|i| (i * 31) as u8).collect();
        let text = encode(HRP_PUBLIC, &payload, false);
        assert!(text.len() > 90);
        let sep = text.rfind('1').unwrap();
        let (hrp, data) = (&text[..sep], &text[sep + 1..]);
        assert_eq!(checksum_constant(hrp, data), Some(BECH32_CONST));
        let mut out = alloc::vec![0u8; payload.len()];
        let n = convert(&data[..data.len() - 6], 0, &mut out).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(out, payload);
    }

    // short values are written unchanged, including exactly 60 characters.
    #[test]
    fn abbreviate_short_is_unchanged() {
        for value in ["", "wcp1", &"a".repeat(ABBREVIATE_MAX)] {
            let mut out = String::new();
            abbreviate(value, &mut out).unwrap();
            assert_eq!(out, value);
        }
    }

    // one character over the threshold keeps 40 leading and 10 trailing.
    #[test]
    fn abbreviate_long_keeps_ends() {
        let value = "a".repeat(ABBREVIATE_MAX + 1);
        let mut out = String::new();
        abbreviate(&value, &mut out).unwrap();
        assert_eq!(
            out,
            format!(
                "{}[...]{}",
                "a".repeat(ABBREVIATE_HEAD),
                "a".repeat(ABBREVIATE_TAIL)
            )
        );
        assert_eq!(out.chars().count(), ABBREVIATE_HEAD + 5 + ABBREVIATE_TAIL);
    }

    // multi-byte characters are kept whole, never split at a byte offset.
    #[test]
    fn abbreviate_respects_char_boundaries() {
        let value = "é".repeat(100);
        let mut out = String::new();
        abbreviate(&value, &mut out).unwrap();
        assert_eq!(
            out,
            format!(
                "{}[...]{}",
                "é".repeat(ABBREVIATE_HEAD),
                "é".repeat(ABBREVIATE_TAIL)
            )
        );

        // the 40th character is two bytes wide.
        let value = format!("{}{}", "a".repeat(ABBREVIATE_HEAD - 1), "é".repeat(30));
        let mut out = String::new();
        abbreviate(&value, &mut out).unwrap();
        assert!(out.starts_with(&format!("{}é", "a".repeat(ABBREVIATE_HEAD - 1))));
    }

    // a real post-quantum public key is about 1900 characters.
    #[test]
    fn abbreviate_full_pq_key() {
        let text = crate::KeyPair::from_ikm(&[0x42; 32])
            .unwrap()
            .public()
            .to_text();
        assert!(text.chars().count() > 1800);

        let mut out = String::new();
        abbreviate(&text, &mut out).unwrap();
        assert_eq!(out.chars().count(), ABBREVIATE_HEAD + 5 + ABBREVIATE_TAIL);
        assert!(out.starts_with(&text[..ABBREVIATE_HEAD]));
        assert!(out.ends_with(&text[text.len() - ABBREVIATE_TAIL..]));
        assert!(out.contains("[...]"));
    }

    // strict padding: incomplete groups must be short and zero.
    #[test]
    fn strict_padding() {
        let mut out = [0u8; 4];
        assert_eq!(convert("qq", 0, &mut out), Ok(1));
        assert_eq!(convert("qp", 0, &mut out), Err(Error::BadKey));
        assert_eq!(convert("q", 0, &mut out), Err(Error::BadKey));
    }

    // non-zero trailing padding must fail before any key byte is written, and
    // the caller's buffer must be wiped on error.
    #[test]
    fn bad_padding_wipes_out() {
        let mut payload = alloc::vec![FORMAT_VERSION, crate::SUITE];
        payload.extend_from_slice(&[0x42; crate::PRIVATE_SEED_LEN]);

        let mut groups = Vec::new();
        let mut acc = 0u32;
        let mut bits = 0u32;
        for &b in &payload {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                groups.push(((acc >> bits) & 31) as u8);
            }
        }
        if bits > 0 {
            let pad = 5 - bits;
            groups.push((((acc << pad) & 31) | ((1 << pad) - 1)) as u8);
        }
        let text = encode_groups(HRP_SECRET, &groups, true);

        let mut out = [0xffu8; crate::PRIVATE_SEED_LEN];
        assert_eq!(
            PrivateKey::from_text_into(&text, &mut out),
            Err(Error::BadKey)
        );
        assert_eq!(out, [0u8; crate::PRIVATE_SEED_LEN]);
    }

    // malformed payloads are rejected after the checksum.
    #[test]
    fn payload_checks() {
        let suite = crate::SUITE;
        let mut out = [0u8; crate::PUBLIC_LEN];

        let bad_version = encode(HRP_PUBLIC, &[2, suite], false);
        assert_eq!(
            decode(
                &bad_version,
                HRP_PUBLIC,
                Kind::Public,
                crate::PUBLIC_LEN,
                &mut out
            ),
            Err(Error::BadVersion)
        );

        let unknown = encode(HRP_PUBLIC, &[FORMAT_VERSION, 0x7f], false);
        assert_eq!(
            decode(
                &unknown,
                HRP_PUBLIC,
                Kind::Public,
                crate::PUBLIC_LEN,
                &mut out
            ),
            Err(Error::BadSuite)
        );

        let short = encode(HRP_PUBLIC, &[FORMAT_VERSION, suite], false);
        assert_eq!(
            decode(
                &short,
                HRP_PUBLIC,
                Kind::Public,
                crate::PUBLIC_LEN,
                &mut out
            ),
            Err(Error::BadLength)
        );

        let mut long = alloc::vec![FORMAT_VERSION, suite];
        long.extend_from_slice(&[0u8; crate::PUBLIC_LEN]);
        long.push(0);
        let long = encode(HRP_PUBLIC, &long, false);
        assert_eq!(
            decode(&long, HRP_PUBLIC, Kind::Public, crate::PUBLIC_LEN, &mut out),
            Err(Error::BadLength)
        );

        let mut exact = alloc::vec![FORMAT_VERSION, suite];
        exact.extend_from_slice(&[0xff; crate::PUBLIC_LEN]);
        let exact = encode(HRP_PUBLIC, &exact, false);
        assert_eq!(
            decode(
                &exact,
                HRP_PUBLIC,
                Kind::Public,
                crate::PUBLIC_LEN,
                &mut out
            ),
            Ok(())
        );
        // 0xff bytes are not a valid ml-kem public key.
        assert_eq!(PublicKey::from_text(&exact), Err(Error::BadKey));
    }

    // a suite-2 payload is rejected by a suite-1 key.
    #[test]
    fn wrong_suite_for_key() {
        let mut out = [0u8; crate::PUBLIC_LEN];
        #[cfg(feature = "hybrid-inout")]
        {
            let mut payload = alloc::vec![FORMAT_VERSION, hybrid::SUITE];
            payload.extend_from_slice(&[0u8; hybrid::PUBLIC_LEN]);
            let text = encode(HRP_PUBLIC, &payload, false);
            assert_eq!(
                decode(&text, HRP_PUBLIC, Kind::Public, crate::PUBLIC_LEN, &mut out),
                Err(Error::BadLength)
            );
        }
        #[cfg(not(feature = "hybrid-inout"))]
        {
            let payload = [FORMAT_VERSION, 2];
            let text = encode(HRP_PUBLIC, &payload, false);
            assert_eq!(
                decode(&text, HRP_PUBLIC, Kind::Public, crate::PUBLIC_LEN, &mut out),
                Err(Error::BadSuite)
            );
        }
    }

    // case, separator, prefix and checksum strictness.
    #[test]
    fn text_checks() {
        let mut key = [0u8; crate::PRIVATE_SEED_LEN];
        let payload = {
            let mut p = alloc::vec![FORMAT_VERSION, crate::SUITE];
            p.extend_from_slice(&[0x42; crate::PRIVATE_SEED_LEN]);
            p
        };
        let text = encode(HRP_SECRET, &payload, true);

        // mixed case.
        let mixed = format!("{}{}", text[..1].to_ascii_lowercase(), &text[1..]);
        assert_eq!(
            decode(
                &mixed,
                HRP_SECRET,
                Kind::Private,
                crate::PRIVATE_SEED_LEN,
                &mut key
            ),
            Err(Error::BadKey)
        );

        // wrong prefix.
        let wrong = format!("wcp{}", &text[text.find('1').unwrap()..]);
        assert_eq!(
            decode(
                &wrong,
                HRP_SECRET,
                Kind::Private,
                crate::PRIVATE_SEED_LEN,
                &mut key
            ),
            Err(Error::BadKey)
        );

        // bad checksum: change one data character.
        let mut bad = text.clone().into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'A' { b'Q' } else { b'A' };
        let bad = String::from_utf8(bad).unwrap();
        assert_eq!(
            decode(
                &bad,
                HRP_SECRET,
                Kind::Private,
                crate::PRIVATE_SEED_LEN,
                &mut key
            ),
            Err(Error::BadKey)
        );

        // truncation.
        let short = &text[..text.len() - 1];
        assert_eq!(
            decode(
                short,
                HRP_SECRET,
                Kind::Private,
                crate::PRIVATE_SEED_LEN,
                &mut key
            ),
            Err(Error::BadKey)
        );

        // trailing junk.
        let junk = format!("{text}q");
        assert_eq!(
            decode(
                &junk,
                HRP_SECRET,
                Kind::Private,
                crate::PRIVATE_SEED_LEN,
                &mut key
            ),
            Err(Error::BadKey)
        );

        // canonical encoding is accepted.
        assert_eq!(
            decode(
                &text,
                HRP_SECRET,
                Kind::Private,
                crate::PRIVATE_SEED_LEN,
                &mut key
            ),
            Ok(())
        );
        assert_eq!(&key[..], &[0x42; crate::PRIVATE_SEED_LEN][..]);
    }
}
