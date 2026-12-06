use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};

use crate::{
    Aead, ENC_LEN, Error, HEADER, HEADER_LEN, Kdf, Kem, PrivateKey, PublicKey, SUITE, TAG_LEN,
    VERSION,
};

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// sealed envelope view.
#[derive(Clone, Copy, Debug)]
pub struct Envelope<'a> {
    /// wire version.
    pub version: u8,
    /// suite id.
    pub suite: u8,
    /// encapsulated key.
    pub enc: &'a [u8],
    /// ciphertext.
    pub ct: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// parse an envelope.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER_LEN + TAG_LEN {
            return Err(Error::BadLength);
        }
        if bytes[0] != VERSION {
            return Err(Error::BadVersion);
        }
        let enc_len = match bytes[1] {
            SUITE => ENC_LEN,
            #[cfg(feature = "hybrid")]
            crate::hybrid::SUITE => crate::hybrid::ENC_LEN,
            _ => return Err(Error::BadSuite),
        };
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
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.enc.len() + self.ct.len());
        out.push(self.version);
        out.push(self.suite);
        out.extend_from_slice(self.enc);
        out.extend_from_slice(self.ct);
        out
    }
}

pub(crate) fn header(suite: u8) -> [u8; HEADER_LEN] {
    [VERSION, suite]
}

/// write hpke info into a caller-provided buffer.
pub fn write_info(buf: &mut [u8], prefix: &[u8], context: &[u8]) -> Result<usize, Error> {
    let len = 2 + prefix.len() + context.len();
    if buf.len() < len || prefix.len() > u16::MAX as usize {
        return Err(Error::BadLength);
    }
    buf[..2].copy_from_slice(&(prefix.len() as u16).to_be_bytes());
    buf[2..2 + prefix.len()].copy_from_slice(prefix);
    buf[2 + prefix.len()..len].copy_from_slice(context);
    Ok(len)
}

/// build hpke info in a vec.
///
/// returns `bad length` if the prefix is longer than `u16::max`.
#[cfg(feature = "alloc")]
pub fn info(prefix: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    if prefix.len() > u16::MAX as usize {
        return Err(Error::BadLength);
    }
    let mut out = alloc::vec![0u8; 2 + prefix.len() + context.len()];
    let n = write_info(&mut out, prefix, context)?;
    out.truncate(n);
    Ok(out)
}

fn fill_aad<'a>(buf: &'a mut [u8], suite: u8, aad: &[u8]) -> Result<&'a [u8], Error> {
    if buf.len() != HEADER_LEN + aad.len() {
        return Err(Error::BadLength);
    }
    buf[..HEADER_LEN].copy_from_slice(&header(suite));
    buf[HEADER_LEN..].copy_from_slice(aad);
    Ok(buf)
}

#[cfg(feature = "alloc")]
pub(crate) fn full_aad(suite: u8, aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + aad.len());
    out.extend_from_slice(&header(suite));
    out.extend_from_slice(aad);
    out
}

#[cfg(feature = "alloc")]
pub(crate) fn frame(suite: u8, enc: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + enc.len() + ct.len());
    out.extend_from_slice(&header(suite));
    out.extend_from_slice(enc);
    out.extend_from_slice(ct);
    out
}

/// seal into a caller-provided buffer, without allocating.
pub fn seal_inout(
    info: &[u8],
    pk: &PublicKey,
    pt: &[u8],
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &mut [u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<usize, Error> {
    let needed = HEADER_LEN + ENC_LEN + pt.len() + TAG_LEN;
    if out.len() < needed {
        return Err(Error::BadLength);
    }
    let full = fill_aad(aad_buf, SUITE, aad)?;
    let pk = pk.hpke()?;
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, info, rng)?;

    out[..HEADER_LEN].copy_from_slice(&HEADER);
    let enc_bytes = enc.to_bytes();
    out[HEADER_LEN..HEADER_LEN + ENC_LEN].copy_from_slice(enc_bytes.as_slice());

    let body = HEADER_LEN + ENC_LEN;
    let buffer = hpke::inout::InOutBuf::new(pt, &mut out[body..body + pt.len()])
        .map_err(|_| Error::BadLength)?;
    let tag = ctx.seal_inout_detached(buffer, full)?;
    let tag_bytes = tag.to_bytes();
    out[body + pt.len()..needed].copy_from_slice(tag_bytes.as_slice());
    Ok(needed)
}

/// open into a caller-provided buffer, without allocating.
pub fn open_inout(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    aad: &[u8],
    aad_buf: &mut [u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let env = Envelope::parse(bytes)?;
    if env.suite != SUITE {
        return Err(Error::BadSuite);
    }
    if env.ct.len() < TAG_LEN || out.len() < env.ct.len() - TAG_LEN {
        return Err(Error::BadLength);
    }
    let full = fill_aad(aad_buf, SUITE, aad)?;
    let (body, tag_bytes) = env.ct.split_at(env.ct.len() - TAG_LEN);
    let tag = <hpke::aead::AeadTag<Aead> as Deserializable>::from_bytes(tag_bytes)?;
    let sk = sk.hpke()?;
    let enc = <<Kem as KemTrait>::EncappedKey as Deserializable>::from_bytes(env.enc)?;
    let mut ctx = hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, info)?;
    let buffer =
        hpke::inout::InOutBuf::new(body, &mut out[..body.len()]).map_err(|_| Error::BadLength)?;
    ctx.open_inout_detached(buffer, full, &tag)?;
    Ok(body.len())
}

#[cfg(feature = "alloc")]
pub(crate) fn seal_base<K: KemTrait>(
    suite: u8,
    info: &[u8],
    pk: &K::PublicKey,
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<Vec<u8>, Error> {
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<Aead, Kdf, K>(&OpModeS::Base, pk, info, rng)?;
    let ct = ctx.seal(pt, &full_aad(suite, aad))?;
    Ok(frame(suite, enc.to_bytes().as_slice(), &ct))
}

#[cfg(feature = "std")]
pub(crate) fn seal_base_sys<K: KemTrait>(
    suite: u8,
    info: &[u8],
    pk: &K::PublicKey,
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let (enc, mut ctx) = hpke::setup_sender::<Aead, Kdf, K>(&OpModeS::Base, pk, info)?;
    let ct = ctx.seal(pt, &full_aad(suite, aad))?;
    Ok(frame(suite, enc.to_bytes().as_slice(), &ct))
}

#[cfg(feature = "alloc")]
pub(crate) fn open_base<K: KemTrait>(
    suite: u8,
    info: &[u8],
    sk: &K::PrivateKey,
    env: &Envelope<'_>,
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    if env.suite != suite {
        return Err(Error::BadSuite);
    }
    let enc = <K::EncappedKey as Deserializable>::from_bytes(env.enc)?;
    let mut ctx = hpke::setup_receiver::<Aead, Kdf, K>(&OpModeR::Base, sk, &enc, info)?;
    Ok(ctx.open(env.ct, &full_aad(suite, aad))?)
}

pub(crate) fn export_base<K: KemTrait>(
    suite: u8,
    info: &[u8],
    sk: &K::PrivateKey,
    env: &Envelope<'_>,
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if env.suite != suite {
        return Err(Error::BadSuite);
    }
    let enc = <K::EncappedKey as Deserializable>::from_bytes(env.enc)?;
    let recv = hpke::setup_receiver::<Aead, Kdf, K>(&OpModeR::Base, sk, &enc, info)?;
    Ok(recv.export(ctx, out)?)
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

/// pre-shared key and its id.
#[derive(Clone, Copy, Debug)]
pub struct Psk<'a> {
    /// secret key material, at least 32 bytes of entropy.
    pub key: &'a [u8],
    /// public key identifier, bound into the key schedule.
    pub id: &'a [u8],
}

#[cfg(feature = "alloc")]
fn psk_bundle<'a>(psk: &'a Psk<'a>) -> Result<hpke::PskBundle<'a>, Error> {
    hpke::PskBundle::new(psk.key, psk.id).map_err(|_| Error::BadPsk)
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
    let bundle = psk_bundle(psk)?;
    let pk = pk.hpke()?;
    let (enc, mut ctx) =
        hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(&OpModeS::Psk(bundle), &pk, info, rng)?;
    let ct = ctx.seal(pt, &full_aad(SUITE, aad))?;
    Ok(frame(SUITE, enc.to_bytes().as_slice(), &ct))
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
    let bundle = psk_bundle(psk)?;
    let pk = pk.hpke()?;
    let (enc, mut ctx) = hpke::setup_sender::<Aead, Kdf, Kem>(&OpModeS::Psk(bundle), &pk, info)?;
    let ct = ctx.seal(pt, &full_aad(SUITE, aad))?;
    Ok(frame(SUITE, enc.to_bytes().as_slice(), &ct))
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
    let bundle = psk_bundle(psk)?;
    let env = Envelope::parse(bytes)?;
    if env.suite != SUITE {
        return Err(Error::BadSuite);
    }
    let sk = sk.hpke()?;
    let enc = <<Kem as KemTrait>::EncappedKey as Deserializable>::from_bytes(env.enc)?;
    let mut ctx = hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Psk(bundle), &sk, &enc, info)?;
    Ok(ctx.open(env.ct, &full_aad(SUITE, aad))?)
}

/// export a secret from an envelope.
///
/// `aad` is accepted for symmetry but not used: the hpke exporter does not
/// authenticate the ciphertext. call `open` first when authenticity matters.
pub fn export(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    _aad: &[u8],
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let env = Envelope::parse(bytes)?;
    export_base::<Kem>(SUITE, info, &sk.hpke()?, &env, ctx, out)
}
