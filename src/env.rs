use alloc::vec::Vec;

use crate::{ENC_LEN, Error, HEADER_LEN, SUITE, TAG_LEN, VERSION};

#[cfg(feature = "alloc")]
use crate::{Aead, Kdf, Kem, PrivateKey, PublicKey};
#[cfg(feature = "alloc")]
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};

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
        if bytes.len() < HEADER_LEN + ENC_LEN + TAG_LEN {
            return Err(Error::BadLength);
        }
        if bytes[0] != VERSION {
            return Err(Error::BadVersion);
        }
        if bytes[1] != SUITE {
            return Err(Error::BadSuite);
        }
        Ok(Self {
            version: bytes[0],
            suite: bytes[1],
            enc: &bytes[HEADER_LEN..HEADER_LEN + ENC_LEN],
            ct: &bytes[HEADER_LEN + ENC_LEN..],
        })
    }

    /// encode to bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.enc.len() + self.ct.len());
        out.push(self.version);
        out.push(self.suite);
        out.extend_from_slice(self.enc);
        out.extend_from_slice(self.ct);
        out
    }
}

/// build hpke info from an app prefix and a context.
pub fn info(prefix: &[u8], context: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + prefix.len() + context.len());
    out.extend_from_slice(&(prefix.len() as u16).to_be_bytes());
    out.extend_from_slice(prefix);
    out.extend_from_slice(context);
    out
}

#[cfg(feature = "alloc")]
fn full_aad(aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + aad.len());
    out.push(VERSION);
    out.push(SUITE);
    out.extend_from_slice(aad);
    out
}

#[cfg(feature = "alloc")]
fn finish_sender(
    enc: <Kem as KemTrait>::EncappedKey,
    mut ctx: hpke::aead::AeadCtxS<Aead, Kdf, Kem>,
    pt: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let ct = ctx.seal(pt, &full_aad(aad))?;
    let enc_bytes = enc.to_bytes();
    let mut out = Vec::with_capacity(HEADER_LEN + enc_bytes.len() + ct.len());
    out.push(VERSION);
    out.push(SUITE);
    out.extend_from_slice(enc_bytes.as_slice());
    out.extend_from_slice(&ct);
    Ok(out)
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
    let pk = pk.hpke()?;
    let (enc, ctx) = hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, info, rng)?;
    finish_sender(enc, ctx, pt, aad)
}

/// seal with system randomness.
#[cfg(feature = "std")]
pub fn seal(info: &[u8], pk: &PublicKey, pt: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let pk = pk.hpke()?;
    let (enc, ctx) = hpke::setup_sender::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, info)?;
    finish_sender(enc, ctx, pt, aad)
}

/// open an envelope.
#[cfg(feature = "alloc")]
pub fn open(info: &[u8], sk: &PrivateKey, bytes: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let env = Envelope::parse(bytes)?;
    let sk = sk.hpke()?;
    let enc = <<Kem as KemTrait>::EncappedKey as Deserializable>::from_bytes(env.enc)?;
    let mut ctx = hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, info)?;
    Ok(ctx.open(env.ct, &full_aad(aad))?)
}

/// export a secret from an envelope.
#[cfg(feature = "alloc")]
pub fn export(
    info: &[u8],
    sk: &PrivateKey,
    bytes: &[u8],
    aad: &[u8],
    ctx: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let env = Envelope::parse(bytes)?;
    let sk = sk.hpke()?;
    let enc = <<Kem as KemTrait>::EncappedKey as Deserializable>::from_bytes(env.enc)?;
    let recv = hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, info)?;
    let _ = aad;
    Ok(recv.export(ctx, out)?)
}
