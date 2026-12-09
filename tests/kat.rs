#![cfg(feature = "alloc")]

mod support;

use support::{field, rng::Fixed};

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::AesGcm128,
    kdf::HkdfSha256, kem::MlKem768,
};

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

    // the kem shared secret and enc are checkable through the public hpke api.
    let mut encap_rng = Fixed::new(h("ikmE"));
    let (shared_secret, encapped) =
        <MlKem768 as KemTrait>::encap_with_rng(&pk, None, &mut encap_rng).unwrap();
    assert_eq!(encapped.to_bytes().as_slice(), h("enc").as_slice());
    assert_eq!(shared_secret.0.as_slice(), h("shared_secret").as_slice());

    // this vector carries a single `export` object; also accept an `exports` array so
    // every entry is checked if the vector is ever updated to that shape.
    let exports: Vec<&serde_json::Value> = match v.get("exports") {
        Some(serde_json::Value::Array(items)) => items.iter().collect(),
        _ => vec![&v["export"]],
    };
    assert!(!exports.is_empty());
    for entry in exports {
        let ctx = hex::decode(entry["exporter_context"].as_str().unwrap()).unwrap();
        let len = entry["L"].as_u64().unwrap() as usize;
        let expected = hex::decode(entry["exported_value"].as_str().unwrap()).unwrap();
        assert_eq!(expected.len(), len);
        let mut out = vec![0u8; len];
        receiver.export(&ctx, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    // `key`, `base_nonce` and `exporter_secret` are internal to the hpke context and
    // not exposed by its public api, so they are not asserted here.
}

// independent-implementation vector: sealed by hpke-rs with the libcrux
// backend. see tests/vectors/README.md for provenance.
#[test]
fn independent_hpke_rs_kat_base() {
    use wcp_core::{KeyPair, PrivateKey, open};

    let data = include_str!("data/kat-base.txt");
    let sk = PrivateKey::from_seed(&field(data, "sk")).unwrap();
    assert_eq!(
        KeyPair::from_seed(sk.as_seed())
            .unwrap()
            .public()
            .as_bytes(),
        field(data, "pk")
    );
    let env = field(data, "enc");
    assert_eq!(
        open(&field(data, "info"), &sk, &env, &field(data, "aad")).unwrap(),
        field(data, "pt")
    );
}

#[cfg(feature = "hybrid")]
#[test]
fn independent_hpke_rs_kat_hybrid() {
    use wcp_core::hybrid::{KeyPair, PrivateKey, open};

    let data = include_str!("data/kat-hybrid.txt");
    let sk = PrivateKey::from_seed(&field(data, "sk")).unwrap();
    assert_eq!(
        KeyPair::from_seed(sk.as_seed())
            .unwrap()
            .public()
            .as_bytes(),
        field(data, "pk")
    );
    let env = field(data, "enc");
    assert_eq!(
        open(&field(data, "info"), &sk, &env, &field(data, "aad")).unwrap(),
        field(data, "pt")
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
