//! optional pem-like armor for envelopes.
//!
//! armor wraps an envelope in a text block:
//!
//! ```text
//! -----BEGIN WCP ENCRYPTED FILE-----
//! <base64, 64 columns per line>
//! -----END WCP ENCRYPTED FILE-----
//! ```
//!
//! encoding is standard base64 (rfc 4648, with padding), lf line endings and
//! a final newline after the end marker.
//!
//! decoding is strict. crlf is normalized, the markers must be exact, a line
//! is at most 64 columns, a short line must be the last data line, padding and
//! trailing bits must be canonical, and only base64 alphabet characters are
//! accepted (no embedded whitespace). the newline after the end marker is
//! optional; any other data after it is rejected.
//!
//! malformed armor text returns [`Error::BadArmor`]; a too-small output
//! buffer or an unrepresentable length returns [`Error::BadLength`].

use crate::Error;

const BEGIN: &[u8] = b"-----BEGIN WCP ENCRYPTED FILE-----";
const END: &[u8] = b"-----END WCP ENCRYPTED FILE-----";
const LINE: usize = 64;
const PAD: u8 = b'=';
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// armor an envelope into `out`.
///
/// returns the number of bytes written. `out` must hold the whole block, see
/// [`to_armor`] for the exact format. returns [`Error::BadLength`] if `out` is
/// too small.
///
/// # Examples
///
/// ```
/// let mut out = [0u8; 128];
/// let n = wcp_core::armor::armor_into(b"hello", &mut out).unwrap();
/// assert!(out[..n].starts_with(b"-----BEGIN WCP ENCRYPTED FILE-----\n"));
/// assert!(out[..n].ends_with(b"-----END WCP ENCRYPTED FILE-----\n"));
/// ```
pub fn armor_into(envelope: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let need = encoded_len(envelope.len()).ok_or(Error::BadLength)?;
    if out.len() < need {
        return Err(Error::BadLength);
    }

    let mut w = Writer { out, pos: 0 };
    w.put(BEGIN)?;
    w.byte(b'\n')?;

    // one bounds-checked copy per quad: line is a multiple of four, so a quad
    // never straddles a line break.
    let mut col = 0;
    for chunk in envelope.chunks(3) {
        if col == LINE {
            w.byte(b'\n')?;
            col = 0;
        }
        w.put(&encode_quad(chunk))?;
        col += 4;
    }
    if col > 0 {
        w.byte(b'\n')?;
    }

    w.put(END)?;
    w.byte(b'\n')?;
    Ok(w.pos)
}

/// total armored length for an envelope of `envelope_len` bytes.
///
/// includes both markers, the newline after every data line and the final
/// newline, so it is exactly the number of bytes [`armor_into`] writes for a
/// well-formed envelope. arithmetic saturates: [`usize::MAX`] means the real
/// length does not fit in a `usize`.
pub fn armor_len(envelope_len: usize) -> usize {
    encoded_len(envelope_len).unwrap_or(usize::MAX)
}

/// upper bound on the decoded length of `text_len` bytes of armored text.
///
/// useful for sizing the output buffer of [`dearmor_into`]. every four
/// characters decode to at most three bytes, hence `text_len / 4 * 3 + 3`.
/// the arithmetic saturates instead of overflowing.
pub fn max_decoded_len(text_len: usize) -> usize {
    text_len
        .saturating_div(4)
        .saturating_mul(3)
        .saturating_add(3)
}

/// parse an armored envelope from `text` into `out`.
///
/// returns the number of bytes written. decoding never writes past `out`:
/// returns [`Error::BadLength`] if the decoded envelope does not fit.
/// returns [`Error::BadArmor`] for malformed armor.
///
/// on error, every byte already decoded into `out` is zeroed before
/// returning; bytes past that prefix are left untouched.
///
/// # Examples
///
/// ```
/// let text = b"-----BEGIN WCP ENCRYPTED FILE-----\n\
///              aGVsbG8=\n\
///              -----END WCP ENCRYPTED FILE-----\n";
/// let mut out = [0u8; 8];
/// let n = wcp_core::armor::dearmor_into(text, &mut out).unwrap();
/// assert_eq!(&out[..n], b"hello");
/// ```
pub fn dearmor_into(text: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let mut dec = Decoder::new(out);
    match decode_into(text, &mut dec) {
        Ok(n) => Ok(n),
        Err(err) => {
            dec.clear_written();
            Err(err)
        }
    }
}

fn decode_into(text: &[u8], dec: &mut Decoder<'_>) -> Result<usize, Error> {
    let mut rest = text;
    let first = next_line(&mut rest)?.ok_or(Error::BadArmor)?;
    if first != BEGIN {
        return Err(Error::BadArmor);
    }

    let mut ended = false;
    while let Some(line) = next_line(&mut rest)? {
        if line == END {
            ended = true;
            break;
        }
        if line.is_empty() || line.len() > LINE {
            return Err(Error::BadArmor);
        }
        // a short line can only be the last data line
        if line.len() < LINE {
            let mut peek = rest;
            if next_line(&mut peek) != Ok(Some(END)) {
                return Err(Error::BadArmor);
            }
        }
        for &c in line {
            dec.push(c)?;
        }
    }

    if !ended || !rest.is_empty() {
        return Err(Error::BadArmor);
    }
    dec.finish()
}

/// armor an envelope into a new string.
///
/// returns [`Error::BadLength`] if the armored length does not fit, or
/// [`Error::BadArmor`] if the encoded text is not valid utf-8 (it always is).
///
/// # Examples
///
/// ```
/// let text = wcp_core::armor::to_armor(b"hello").unwrap();
/// assert_eq!(wcp_core::armor::from_armor(&text).unwrap(), b"hello");
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn to_armor(envelope: &[u8]) -> Result<alloc::string::String, Error> {
    use alloc::{string::String, vec};

    let need = encoded_len(envelope.len()).ok_or(Error::BadLength)?;
    let mut buf = vec![0u8; need];
    let n = armor_into(envelope, &mut buf)?;
    buf.truncate(n);
    String::from_utf8(buf).map_err(|_| Error::BadArmor)
}

/// parse an armored envelope into a new vector.
///
/// returns [`Error::BadArmor`] for malformed armor. the allocation is bounded
/// by the input text length, so this never returns [`Error::BadLength`].
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn from_armor(text: &str) -> Result<alloc::vec::Vec<u8>, Error> {
    use alloc::vec;

    let cap = max_decoded_len(text.len());
    let mut out = vec![0u8; cap];
    let n = dearmor_into(text.as_bytes(), &mut out)?;
    out.truncate(n);
    Ok(out)
}

// total armored length for `n` envelope bytes, none on overflow
fn encoded_len(n: usize) -> Option<usize> {
    let b64 = (n / 3)
        .checked_mul(4)?
        .checked_add(if n.is_multiple_of(3) { 0 } else { 4 })?;
    let lines = b64.div_ceil(LINE);
    BEGIN
        .len()
        .checked_add(1)?
        .checked_add(b64)?
        .checked_add(lines)?
        .checked_add(END.len())?
        .checked_add(1)
}

// base64 of one 1..=3 byte chunk, padded
fn encode_quad(chunk: &[u8]) -> [u8; 4] {
    debug_assert!(!chunk.is_empty() && chunk.len() <= 3);
    let b0 = chunk[0] as u32;
    let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
    let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
    let n = (b0 << 16) | (b1 << 8) | b2;
    let mut q = [
        ALPHABET[((n >> 18) & 63) as usize],
        ALPHABET[((n >> 12) & 63) as usize],
        ALPHABET[((n >> 6) & 63) as usize],
        ALPHABET[(n & 63) as usize],
    ];
    match chunk.len() {
        1 => {
            q[2] = PAD;
            q[3] = PAD;
        }
        2 => q[3] = PAD,
        _ => {}
    }
    q
}

// next line, crlf normalized, none when the input is exhausted.
//
// at most LINE + 2 bytes are scanned (64 columns plus a possible cr and the
// newline), so a hostile overlong line costs bounded work. on that error `rest`
// is advanced by the scanned prefix, keeping the consumed length observable.
fn next_line<'a>(rest: &mut &'a [u8]) -> Result<Option<&'a [u8]>, Error> {
    let all = *rest;
    if all.is_empty() {
        return Ok(None);
    }
    let scan = &all[..all.len().min(LINE + 2)];
    match scan.iter().position(|&b| b == b'\n') {
        Some(i) => {
            let mut line = &all[..i];
            *rest = &all[i + 1..];
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            Ok(Some(line))
        }
        None if all.len() > LINE + 2 => {
            *rest = &all[LINE + 2..];
            Err(Error::BadArmor)
        }
        None => {
            *rest = &[];
            // a final line without a newline still gets its cr trimmed
            let mut line = all;
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            Ok(Some(line))
        }
    }
}

fn val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let end = self.pos.checked_add(bytes.len()).ok_or(Error::BadLength)?;
        let dst = self.out.get_mut(self.pos..end).ok_or(Error::BadLength)?;
        dst.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn byte(&mut self, b: u8) -> Result<(), Error> {
        let slot = self.out.get_mut(self.pos).ok_or(Error::BadLength)?;
        *slot = b;
        self.pos += 1;
        Ok(())
    }
}

struct Decoder<'a> {
    out: &'a mut [u8],
    pos: usize,
    quad: [u8; 4],
    qlen: usize,
    done: bool,
}

impl<'a> Decoder<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            pos: 0,
            quad: [0; 4],
            qlen: 0,
            done: false,
        }
    }

    fn push(&mut self, c: u8) -> Result<(), Error> {
        if self.done {
            return Err(Error::BadArmor);
        }
        self.quad[self.qlen] = c;
        self.qlen += 1;
        if self.qlen == 4 {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        let q = self.quad;
        let pad = q.iter().rev().take_while(|&&c| c == PAD).count();
        if pad > 2 {
            return Err(Error::BadArmor);
        }

        let mut v = [0u8; 4];
        for i in 0..4 - pad {
            v[i] = val(q[i]).ok_or(Error::BadArmor)?;
        }
        if pad == 1 && v[2] & 0b11 != 0 {
            return Err(Error::BadArmor);
        }
        if pad == 2 && v[1] & 0b1111 != 0 {
            return Err(Error::BadArmor);
        }

        let n = (v[0] as u32) << 18 | (v[1] as u32) << 12 | (v[2] as u32) << 6 | v[3] as u32;
        let bytes = [
            ((n >> 16) & 0xff) as u8,
            ((n >> 8) & 0xff) as u8,
            (n & 0xff) as u8,
        ];
        let count = match pad {
            0 => 3,
            1 => 2,
            _ => 1,
        };
        for &b in &bytes[..count] {
            let slot = self.out.get_mut(self.pos).ok_or(Error::BadLength)?;
            *slot = b;
            self.pos += 1;
        }

        if pad > 0 {
            self.done = true;
        }
        self.qlen = 0;
        Ok(())
    }

    fn finish(&self) -> Result<usize, Error> {
        if self.qlen != 0 {
            return Err(Error::BadArmor);
        }
        Ok(self.pos)
    }

    // zero the prefix written so far, leaving the rest of `out` untouched.
    fn clear_written(&mut self) {
        self.out[..self.pos].fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // rfc 4648 section 10 vectors
    const VECTORS: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"f", b"Zg=="),
        (b"fo", b"Zm8="),
        (b"foo", b"Zm9v"),
        (b"foob", b"Zm9vYg=="),
        (b"fooba", b"Zm9vYmE="),
        (b"foobar", b"Zm9vYmFy"),
    ];

    #[test]
    fn base64_encode_vectors() {
        for &(input, expected) in VECTORS {
            let mut got = [0u8; 8];
            let mut n = 0;
            for chunk in input.chunks(3) {
                got[n..n + 4].copy_from_slice(&encode_quad(chunk));
                n += 4;
            }
            assert_eq!(&got[..n], expected, "encode {input:?}");
        }
    }

    #[test]
    fn base64_decode_vectors() {
        for &(expected, input) in VECTORS {
            let mut out = [0u8; 8];
            let mut d = Decoder::new(&mut out);
            for &c in input {
                d.push(c).unwrap();
            }
            let n = d.finish().unwrap();
            assert_eq!(&out[..n], expected, "decode {input:?}");
        }
    }

    #[test]
    fn armor_len_counts_markers_and_lines() {
        // empty: begin newline end newline
        assert_eq!(armor_len(0), BEGIN.len() + 1 + END.len() + 1);
        // 3 bytes: one 4-column data line
        assert_eq!(armor_len(3), BEGIN.len() + 1 + 4 + 1 + END.len() + 1);
        // 48 bytes: exactly one full 64-column line
        assert_eq!(armor_len(48), BEGIN.len() + 1 + 64 + 1 + END.len() + 1);
        // 49 bytes: a full line plus a 4-column line
        assert_eq!(armor_len(49), BEGIN.len() + 1 + 68 + 2 + END.len() + 1);
    }

    #[test]
    fn sizing_helpers_saturate() {
        assert_eq!(armor_len(usize::MAX), usize::MAX);
        assert_eq!(max_decoded_len(usize::MAX), usize::MAX / 4 * 3 + 3);
    }

    #[test]
    fn next_line_scan_is_bounded() {
        // a 1 mib line is rejected after LINE + 2 bytes: the rest slice is the
        // counter, so it must shrink by exactly that window, not the whole line.
        static INPUT: [u8; 1 << 20] = [b'A'; 1 << 20];
        let mut rest: &[u8] = &INPUT;
        assert_eq!(next_line(&mut rest), Err(Error::BadArmor));
        assert_eq!(rest.len(), INPUT.len() - (LINE + 2));
    }

    #[test]
    fn next_line_accepts_64_columns_with_cr() {
        // 64 columns plus a cr is the longest valid line.
        let mut input = [b'A'; LINE + 2];
        input[LINE] = b'\r';
        input[LINE + 1] = b'\n';
        let mut rest = input.as_slice();
        assert_eq!(next_line(&mut rest), Ok(Some(&input[..LINE])));
        assert!(rest.is_empty());
    }

    #[test]
    fn base64_rejects_non_canonical() {
        let bad: &[&[u8]] = &[
            b"A===", b"AA=A", b"A=AA", b"AB==", b"AAB=", b"AAAA=", b"AA", b"AAA", b"!!!!",
        ];
        for &input in bad {
            let mut out = [0u8; 8];
            let mut d = Decoder::new(&mut out);
            let mut err = None;
            for &c in input {
                if let Err(e) = d.push(c) {
                    err = Some(e);
                    break;
                }
            }
            if err.is_none() {
                err = d.finish().err();
            }
            assert_eq!(err, Some(Error::BadArmor), "{input:?}");
        }
    }
}
