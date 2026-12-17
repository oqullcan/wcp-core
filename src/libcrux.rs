//! optional libcrux-backed ML-KEM-768 for hpke's `Kem` seam.
//!
//! mirrors hpke 0.15.2 `kem::mlkem` wire behavior: kem id 0x0041, a 64-byte
//! seed, and shake256 `labeled_derive` for the derive-keypair step only.
//! the hpke key schedule stays in hpke.

use hpke::{
    Deserializable, HpkeError, Serializable,
    hybrid_array::{Array, typenum::Unsigned, typenum::U32},
    kem::SharedSecret,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use libcrux_ml_kem::mlkem768::{
    MlKem768Ciphertext, MlKem768PublicKey, decapsulate, encapsulate, generate_key_pair,
    validate_public_key,
};

use shake::digest::{ExtendableOutput, Update, XofReader};

// reuse hpke's size types so lib.rs const assertions stay in sync.
type Upstream = hpke::kem::MlKem768;
type PkSize = <<Upstream as hpke::Kem>::PublicKey as Serializable>::OutputSize;
type SkSize = <<Upstream as hpke::Kem>::PrivateKey as Serializable>::OutputSize;
type CtSize = <<Upstream as hpke::Kem>::EncappedKey as Serializable>::OutputSize;

const PK_LEN: usize = PkSize::USIZE;
const SK_LEN: usize = SkSize::USIZE;
const CT_LEN: usize = CtSize::USIZE;

// shake256 labeled derive for DeriveKeyPair, per draft-ietf-hpke-pq-04.
// input: ikm || "HPKE-v1" || "KEM" || I2OSP(kem_id, 2) || len(label) ||
//        label || len(out) || context.
fn derive_seed(ikm: &[u8], out: &mut [u8; SK_LEN]) {
    let label = b"DeriveKeyPair";
    let suite = [b'K', b'E', b'M', 0x00, 0x41];
    let mut h = shake::Shake256::default();
    h.update(ikm);
    h.update(b"HPKE-v1");
    h.update(&suite);
    h.update(&(label.len() as u16).to_be_bytes());
    h.update(label);
    h.update(&(out.len() as u16).to_be_bytes());
    h.update(b"");
    h.finalize_xof().read(out);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PublicKey([u8; PK_LEN]);

impl Serializable for PublicKey {
    type OutputSize = PkSize;

    fn write_exact(&self, buf: &mut [u8]) {
        assert!(buf.len() == PK_LEN);
        buf.copy_from_slice(&self.0);
    }
}

impl Deserializable for PublicKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        if encoded.len() != PK_LEN {
            return Err(HpkeError::IncorrectInputLength(PK_LEN, encoded.len()));
        }
        let mut out = [0u8; PK_LEN];
        out.copy_from_slice(encoded);
        let pk = MlKem768PublicKey::from(&out);
        if !validate_public_key(&pk) {
            return Err(HpkeError::ValidationError);
        }
        Ok(Self(out))
    }
}

#[derive(Clone)]
pub(crate) struct PrivateKey([u8; SK_LEN]);

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for PrivateKey {}

impl ConstantTimeEq for PrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for PrivateKey {}

impl Serializable for PrivateKey {
    type OutputSize = SkSize;

    fn write_exact(&self, buf: &mut [u8]) {
        assert!(buf.len() == SK_LEN);
        buf.copy_from_slice(&self.0);
    }
}

impl Deserializable for PrivateKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        if encoded.len() != SK_LEN {
            return Err(HpkeError::IncorrectInputLength(SK_LEN, encoded.len()));
        }
        let mut out = [0u8; SK_LEN];
        out.copy_from_slice(encoded);
        Ok(Self(out))
    }
}

#[derive(Clone)]
pub(crate) struct EncappedKey([u8; CT_LEN]);

impl Serializable for EncappedKey {
    type OutputSize = CtSize;

    fn write_exact(&self, buf: &mut [u8]) {
        assert!(buf.len() == CT_LEN);
        buf.copy_from_slice(&self.0);
    }
}

impl Deserializable for EncappedKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        if encoded.len() != CT_LEN {
            return Err(HpkeError::IncorrectInputLength(CT_LEN, encoded.len()));
        }
        let mut out = [0u8; CT_LEN];
        out.copy_from_slice(encoded);
        Ok(Self(out))
    }
}

pub(crate) struct MlKem768Libcrux;

impl hpke::Kem for MlKem768Libcrux {
    type PublicKey = PublicKey;
    type PrivateKey = PrivateKey;
    type EncappedKey = EncappedKey;
    type NSecret = U32;
    const KEM_ID: u16 = 0x0041;

    fn sk_to_pk(sk: &Self::PrivateKey) -> Self::PublicKey {
        let kp = generate_key_pair(sk.0);
        PublicKey(*kp.public_key().as_slice())
    }

    fn derive_keypair(ikm: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        let mut seed = [0u8; SK_LEN];
        derive_seed(ikm, &mut seed);
        let kp = generate_key_pair(seed);
        (PrivateKey(seed), PublicKey(*kp.public_key().as_slice()))
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        assert!(
            pk_sender_id.is_none(),
            "libcrux mlkem768 has no authenticated encapsulation"
        );
        let kp = generate_key_pair(sk_recip.0);
        let ct = MlKem768Ciphertext::from(&encapped_key.0);
        let ss = decapsulate(kp.private_key(), &ct);
        Ok(SharedSecret(Array::from(ss)))
    }

    fn encap_with_rng(
        pk_recip: &Self::PublicKey,
        sender_id_keypair: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        csprng: &mut impl hpke::rand_core::CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        assert!(
            sender_id_keypair.is_none(),
            "libcrux mlkem768 has no authenticated encapsulation"
        );
        let pk = MlKem768PublicKey::from(&pk_recip.0);
        let mut m = [0u8; 32];
        csprng.fill_bytes(&mut m);
        let (ct, ss) = encapsulate(&pk, m);
        Ok((SharedSecret(Array::from(ss)), EncappedKey(ct.into())))
    }
}
