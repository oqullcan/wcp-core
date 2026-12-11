#![cfg(feature = "std")]

mod support;

use wcp_core::{Error, KeyPair, Psk, info, open, open_psk, seal, seal_psk, seal_psk_with_rng};

const KEY: [u8; 32] = [9; 32];

// parameters of the committed psk vector in tests/data/psk.txt.
const VECTOR_IKM: [u8; 32] = [0x33; 32];
const VECTOR_KEY: [u8; 32] = [0x44; 32];
const VECTOR_ID: &[u8] = b"device-1";
const VECTOR_RNG: u8 = 0x55;

fn psk_vector() -> String {
    let keys = KeyPair::from_ikm(&VECTOR_IKM).unwrap();
    let psk = Psk::new(&VECTOR_KEY, VECTOR_ID).unwrap();
    let inf = info(b"psk", b"vector").unwrap();
    let pt = b"hello psk";
    let aad = b"aad";
    let mut rng = support::rng::Fixed::new(vec![VECTOR_RNG; 32]);
    let enc = seal_psk_with_rng(&inf, keys.public(), &psk, pt, aad, &mut rng).unwrap();

    format!(
        "# local psk envelope vector, suite 0x01\n\
         # generated with fixed ikm 0x33, psk key 0x44 x32, psk id \"device-1\", fixed rng 0x55\n\
         # info=info(b\"psk\", b\"vector\"), pt=b\"hello psk\", aad=b\"aad\"\n\
         sk={}\n\
         pk={}\n\
         psk={}\n\
         psk_id={}\n\
         info={}\n\
         aad={}\n\
         pt={}\n\
         enc={}\n",
        hex::encode(keys.private().as_seed()),
        hex::encode(keys.public().as_bytes()),
        hex::encode(VECTOR_KEY),
        hex::encode(VECTOR_ID),
        hex::encode(&inf),
        hex::encode(aad),
        hex::encode(pt),
        hex::encode(&enc),
    )
}

#[test]
#[ignore = "rewrites the committed psk vector"]
fn regenerate_psk_vector() {
    std::fs::write(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/psk.txt"),
        psk_vector(),
    )
    .unwrap();
}

// the constants above are the inputs of psk.txt; pin them to the file so a
// hand edit of either side cannot pass.
#[test]
fn vector_constants_match_file() {
    let data = include_str!("data/psk.txt");
    let keys = KeyPair::from_ikm(&VECTOR_IKM).unwrap();
    assert_eq!(
        keys.private().as_seed(),
        support::field(data, "sk").as_slice()
    );
    assert_eq!(&VECTOR_KEY[..], support::field(data, "psk").as_slice());
    assert_eq!(VECTOR_ID, support::field(data, "psk_id").as_slice());

    // rng, info, pt and aad are pinned by regenerating the envelope.
    let psk = Psk::new(&VECTOR_KEY, VECTOR_ID).unwrap();
    let inf = info(b"psk", b"vector").unwrap();
    let mut rng = support::rng::Fixed::new(vec![VECTOR_RNG; 32]);
    let enc = seal_psk_with_rng(&inf, keys.public(), &psk, b"hello psk", b"aad", &mut rng).unwrap();
    assert_eq!(enc, support::field(data, "enc"));
}

#[test]
fn psk_vector_opens_and_exports() {
    let data = include_str!("data/psk.txt");
    let sk = support::field(data, "sk");
    let pk = support::field(data, "pk");
    let key = support::field(data, "psk");
    let id = support::field(data, "psk_id");
    let inf = support::field(data, "info");
    let aad = support::field(data, "aad");
    let pt = support::field(data, "pt");
    let enc = support::field(data, "enc");

    let keys = KeyPair::from_seed(&sk).unwrap();
    assert_eq!(keys.public().as_bytes(), pk.as_slice());
    let psk = Psk::new(&key, &id).unwrap();

    assert_eq!(
        open_psk(&inf, keys.private(), &psk, &enc, &aad).unwrap(),
        pt
    );

    // export is deterministic for the same context and psk.
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    wcp_core::export_psk(&inf, keys.private(), &psk, &enc, b"ctx", &mut a).unwrap();
    wcp_core::export_psk(&inf, keys.private(), &psk, &enc, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);
}

#[test]
fn psk_roundtrip() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk::new(&KEY, b"device-1").unwrap();

    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"aad").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &psk, &env, b"aad").unwrap(),
        b"secret"
    );
}

#[test]
fn wrong_psk_or_id_fails() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk::new(&KEY, b"device-1").unwrap();
    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let wrong_key = Psk::new(&[8; 32], b"device-1").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &wrong_key, &env, b""),
        Err(Error::Crypto)
    );

    let wrong_id = Psk::new(&KEY, b"device-2").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &wrong_id, &env, b""),
        Err(Error::Crypto)
    );
}

#[test]
fn modes_do_not_mix() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk::new(&KEY, b"device-1").unwrap();

    let psk_env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();
    assert_eq!(open(&inf, kp.private(), &psk_env, b""), Err(Error::Crypto));

    let base_env = seal(&inf, kp.public(), b"secret", b"").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &psk, &base_env, b""),
        Err(Error::Crypto)
    );
}

#[test]
fn bad_bundle() {
    assert!(matches!(Psk::new(&KEY, b""), Err(Error::BadPsk)));
    assert!(matches!(Psk::new(&[], b""), Err(Error::BadPsk)));
    assert!(matches!(Psk::new(&[], b"id"), Err(Error::BadPsk)));
    assert!(matches!(Psk::new(&[1; 31], b"id"), Err(Error::BadPsk)));
    let long = vec![1u8; u16::MAX as usize + 1];
    assert!(matches!(Psk::new(&long, b"id"), Err(Error::BadLength)));
    assert!(matches!(Psk::new(&KEY, &long), Err(Error::BadLength)));
}

#[test]
fn psk_at_u16_max_roundtrips() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let key = vec![0x11; u16::MAX as usize];
    let id = vec![0x22; u16::MAX as usize];
    let psk = Psk::new(&key, &id).unwrap();
    assert_eq!(psk.key().len(), u16::MAX as usize);
    assert_eq!(psk.id().len(), u16::MAX as usize);

    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"aad").unwrap();
    assert_eq!(
        open_psk(&inf, kp.private(), &psk, &env, b"aad").unwrap(),
        b"secret"
    );
}

#[test]
fn export_psk() {
    let kp = KeyPair::from_ikm(&[6; 32]).unwrap();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk::new(&KEY, b"device-1").unwrap();
    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    wcp_core::export_psk(&inf, kp.private(), &psk, &env, b"ctx", &mut a).unwrap();
    wcp_core::export_psk(&inf, kp.private(), &psk, &env, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);

    // base export ignores the psk, so it derives a different secret
    wcp_core::export(&inf, kp.private(), &env, b"ctx", &mut b).unwrap();
    assert_ne!(a, b);

    let wrong = Psk::new(&KEY, b"device-2").unwrap();
    wcp_core::export_psk(&inf, kp.private(), &wrong, &env, b"ctx", &mut b).unwrap();
    assert_ne!(a, b);
}

#[test]
fn debug_redacts_key() {
    let psk = Psk::new(&[0x5a; 32], b"device-1").unwrap();
    let dbg = format!("{psk:?}");
    // the id is shown, the key is not: neither its decimal nor its hex form leaks.
    assert_eq!(
        dbg,
        r#"Psk { id: [100, 101, 118, 105, 99, 101, 45, 49], key: "<redacted>" }"#
    );
    assert!(!dbg.contains("90"));
    assert!(!dbg.contains("5a"));
}
