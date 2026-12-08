#![cfg(feature = "alloc")]

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
    aead::AesGcm128,
    kdf::HkdfSha256,
    kem::MlKem768,
    rand_core::{Infallible, TryCryptoRng, TryRng},
};

struct Fixed {
    bytes: Vec<u8>,
    pos: usize,
}

impl Fixed {
    fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, pos: 0 }
    }
}

impl TryRng for Fixed {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for b in dest {
            *b = self.bytes[self.pos % self.bytes.len()];
            self.pos += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

fn field(data: &str, key: &str) -> Vec<u8> {
    let prefix = format!("{key}=");
    let line = data
        .lines()
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| panic!("missing field {key}"));
    hex::decode(&line[prefix.len()..]).unwrap()
}

#[test]
fn local_envelope_vector() {
    use wcp_core::{PrivateKey, PublicKey, open, seal_with_rng};

    let data = include_str!("data/env.txt");
    let sk = PrivateKey::from_seed(&field(data, "sk")).unwrap();
    let pk = PublicKey::from_bytes(&field(data, "pk")).unwrap();
    let inf = field(data, "info");
    let pt = field(data, "pt");
    let aad = field(data, "aad");
    let mut rng = Fixed::new(vec![0x22; 32]);

    let env = seal_with_rng(&inf, &pk, &pt, &aad, &mut rng).unwrap();
    assert_eq!(env, field(data, "enc"));
    assert_eq!(open(&inf, &sk, &env, &aad).unwrap(), pt);
}

#[test]
fn upstream_mlkem768_hkdf_sha256_aes128gcm() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "vectors/pq-mlkem768-hkdfsha256-aes128gcm.json"
    ))
    .unwrap();
    let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    let he = |k: &str| hex::decode(v["encryption"][k].as_str().unwrap()).unwrap();

    let sk = <MlKem768 as KemTrait>::PrivateKey::from_bytes(&h("skRm")).unwrap();
    let pk = <MlKem768 as KemTrait>::PublicKey::from_bytes(&h("pkRm")).unwrap();
    let info = h("info");
    let mut rng = Fixed::new(h("ikmE"));

    let (enc, mut sender) = hpke::setup_sender_with_rng::<AesGcm128, HkdfSha256, MlKem768>(
        &OpModeS::Base,
        &pk,
        &info,
        &mut rng,
    )
    .unwrap();

    assert_eq!(enc.to_bytes().as_slice(), h("enc").as_slice());

    let pt = he("pt");
    let aad = he("aad");
    let ct = sender.seal(&pt, &aad).unwrap();
    assert_eq!(ct, he("ct"));

    let mut receiver =
        hpke::setup_receiver::<AesGcm128, HkdfSha256, MlKem768>(&OpModeR::Base, &sk, &enc, &info)
            .unwrap();
    assert_eq!(receiver.open(&ct, &aad).unwrap(), pt);

    let ctx = hex::decode(v["export"]["exporter_context"].as_str().unwrap()).unwrap();
    let mut out = [0u8; 32];
    receiver.export(&ctx, &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        hex::decode(v["export"]["exported_value"].as_str().unwrap()).unwrap()
    );
}

#[test]
fn vector_source_metadata() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "vectors/pq-mlkem768-hkdfsha256-aes128gcm.json"
    ))
    .unwrap();
    assert_eq!(v["kem_id"].as_u64(), Some(65));
    assert_eq!(v["kdf_id"].as_u64(), Some(1));
    assert_eq!(v["aead_id"].as_u64(), Some(1));
    assert_eq!(v["mode"].as_u64(), Some(0));
    // this official vector does not exercise our shake128 kdf
    assert_ne!(v["kdf_id"].as_u64(), Some(16));
}
