use wcp_core::{Error, KeyPair, Psk, info, open, open_psk, seal, seal_psk};

const KEY: [u8; 32] = [9; 32];

#[test]
fn psk_roundtrip() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk {
        key: &KEY,
        id: b"device-1",
    };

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
    let psk = Psk {
        key: &KEY,
        id: b"device-1",
    };
    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let wrong_key = Psk {
        key: &[8; 32],
        id: b"device-1",
    };
    assert_eq!(
        open_psk(&inf, kp.private(), &wrong_key, &env, b""),
        Err(Error::Crypto)
    );

    let wrong_id = Psk {
        key: &KEY,
        id: b"device-2",
    };
    assert_eq!(
        open_psk(&inf, kp.private(), &wrong_id, &env, b""),
        Err(Error::Crypto)
    );
}

#[test]
fn modes_do_not_mix() {
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk {
        key: &KEY,
        id: b"device-1",
    };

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
    let kp = KeyPair::generate();
    let inf = info(b"app", b"psk").unwrap();
    let psk = Psk { key: &KEY, id: b"" };
    assert_eq!(
        seal_psk(&inf, kp.public(), &psk, b"secret", b""),
        Err(Error::BadPsk)
    );
}
