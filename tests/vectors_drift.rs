#![cfg(feature = "std")]

// rebuild the committed local vectors in tests/data/ from their seeds and
// compare, so a hand edit or an accidental library change shows up as drift.

mod support;

use support::{field, rng::Fixed};

// rng stream for the suite-1 envelope: 0x22 repeated, the seed recorded in
// env.txt and used by tests/kat.rs.
const ENV_RNG: u8 = 0x22;

// the suite-2 vector is the one built by tests/hybrid.rs::fixed_vector: ikm
// 0x66, info b"app"/b"hybrid-vector", plaintext b"hello", empty aad, rng 0x77.
// hybrid.txt has no pt field, so the plaintext lives here.
#[cfg(feature = "hybrid")]
const HYBRID_IKM: [u8; 32] = [0x66; 32];
#[cfg(feature = "hybrid")]
const HYBRID_RNG: u8 = 0x77;

// the suite-1 psk vector, mirroring the constants in tests/psk.rs (which
// asserts they match psk.txt): ikm 0x33, psk key 0x44, id "device-1", rng 0x55.
const PSK_IKM: [u8; 32] = [0x33; 32];
const PSK_KEY: [u8; 32] = [0x44; 32];
const PSK_ID: &[u8] = b"device-1";
const PSK_RNG: u8 = 0x55;

fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn generate() -> (String, String, String) {
    let env_data = include_str!("data/env.txt");
    let sk = field(env_data, "sk");
    let info = field(env_data, "info");
    let pt = field(env_data, "pt");
    let aad = field(env_data, "aad");

    let keys = wcp_core::KeyPair::from_seed(&sk).unwrap();
    let mut rng = Fixed::new(vec![ENV_RNG; 32]);
    let enc = wcp_core::seal_with_rng(&info, keys.public(), &pt, &aad, &mut rng).unwrap();

    let env = format!(
        "# local envelope vector, suite 0x01\n\
         # generated with fixed ikm 0x11 and fixed rng 0x22\n\
         sk={}\n\
         pk={}\n\
         info={}\n\
         pt={}\n\
         aad={}\n\
         enc={}\n",
        hex(&sk),
        hex(keys.public().as_bytes()),
        hex(&info),
        hex(&pt),
        hex(&aad),
        hex(&enc),
    );

    #[cfg(feature = "hybrid")]
    let hybrid = {
        let keys = wcp_core::hybrid::KeyPair::from_ikm(&HYBRID_IKM).unwrap();
        let info = wcp_core::info(b"app", b"hybrid-vector").unwrap();
        let mut rng = Fixed::new(vec![HYBRID_RNG; 32]);
        let env =
            wcp_core::hybrid::seal_with_rng(&info, keys.public(), b"hello", b"", &mut rng).unwrap();

        format!(
            "SK={}\nPK={}\nINFO={}\nENV={}\n",
            hex(keys.private().as_seed()),
            hex(keys.public().as_bytes()),
            hex(&info),
            hex(&env),
        )
    };
    #[cfg(not(feature = "hybrid"))]
    let hybrid = String::new();

    let keys = wcp_core::KeyPair::from_ikm(&PSK_IKM).unwrap();
    let psk = wcp_core::Psk::new(&PSK_KEY, PSK_ID).unwrap();
    let info = wcp_core::info(b"psk", b"vector").unwrap();
    let pt = b"hello psk";
    let aad = b"aad";
    let mut rng = Fixed::new(vec![PSK_RNG; 32]);
    let enc = wcp_core::seal_psk_with_rng(&info, keys.public(), &psk, pt, aad, &mut rng).unwrap();

    let psk_vector = format!(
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
        hex(keys.private().as_seed()),
        hex(keys.public().as_bytes()),
        hex(&PSK_KEY),
        hex(PSK_ID),
        hex(&info),
        hex(aad),
        hex(pt),
        hex(&enc),
    );

    (env, hybrid, psk_vector)
}

#[test]
#[cfg_attr(not(feature = "hybrid"), allow(unused_variables))]
fn vectors_are_up_to_date() {
    // a windows checkout can turn the committed files into crlf, while the
    // generator always writes lf; compare normalized so only real drift fails.
    let committed = |s: &str| s.replace("\r\n", "\n");
    let (env, hybrid, psk) = generate();
    assert_eq!(
        env,
        committed(include_str!("data/env.txt")),
        "tests/data/env.txt is stale; run `cargo test --all-features --test vectors_drift -- --ignored`"
    );
    assert_eq!(
        psk,
        committed(include_str!("data/psk.txt")),
        "tests/data/psk.txt is stale; run `cargo test --all-features --test vectors_drift -- --ignored`"
    );
    #[cfg(feature = "hybrid")]
    assert_eq!(
        hybrid,
        committed(include_str!("data/hybrid.txt")),
        "tests/data/hybrid.txt is stale; run `cargo test --all-features --test vectors_drift -- --ignored`"
    );
}

#[test]
#[ignore = "rewrites the committed vectors"]
#[cfg_attr(not(feature = "hybrid"), allow(unused_variables))]
fn regenerate() {
    let (env, hybrid, psk) = generate();
    std::fs::write(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/env.txt"),
        env,
    )
    .unwrap();
    std::fs::write(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/psk.txt"),
        psk,
    )
    .unwrap();
    #[cfg(feature = "hybrid")]
    std::fs::write(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/hybrid.txt"),
        hybrid,
    )
    .unwrap();
}
