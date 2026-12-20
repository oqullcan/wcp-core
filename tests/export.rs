#![cfg(feature = "std")]

use wcp_core::{
    Error, KeyPair, Psk, export, export_authenticated, export_psk, export_psk_authenticated, info,
    seal, seal_psk,
};

// flip a ciphertext bit; export ignores the ciphertext, open does not.
fn tamper(mut env: Vec<u8>) -> Vec<u8> {
    let last = env.len() - 1;
    env[last] ^= 1;
    env
}

#[test]
fn valid_envelope_exports_the_same_secret() {
    let kp = KeyPair::from_ikm(&[7; 32]).unwrap();
    let inf = info(b"app", b"export").unwrap();
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();

    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    export(&inf, kp.private(), &env, b"ctx", &mut a).unwrap();
    export_authenticated(&inf, kp.private(), &env, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);
}

#[test]
fn tampered_envelope_is_rejected_by_authenticated_export() {
    let kp = KeyPair::from_ikm(&[7; 32]).unwrap();
    let inf = info(b"app", b"export").unwrap();
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();
    let bad = tamper(env.clone());

    // export ignores the ciphertext, so a tampered envelope still exports the
    // same secret. this pins the documented behavior.
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    export(&inf, kp.private(), &env, b"ctx", &mut a).unwrap();
    export(&inf, kp.private(), &bad, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);

    let mut c = [0u8; 32];
    assert_eq!(
        export_authenticated(&inf, kp.private(), &bad, b"ctx", &mut c),
        Err(Error::Crypto)
    );
}

#[test]
fn psk_variant() {
    let kp = KeyPair::from_ikm(&[8; 32]).unwrap();
    let inf = info(b"app", b"psk-export").unwrap();
    let psk = Psk::new(&[9; 32], b"device-1").unwrap();
    let env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    export_psk(&inf, kp.private(), &psk, &env, b"ctx", &mut a).unwrap();
    export_psk_authenticated(&inf, kp.private(), &psk, &env, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);

    let bad = tamper(env);
    assert_eq!(
        export_psk_authenticated(&inf, kp.private(), &psk, &bad, b"ctx", &mut b),
        Err(Error::Crypto)
    );
    // the unauthenticated export still succeeds on the tampered envelope.
    export_psk(&inf, kp.private(), &psk, &bad, b"ctx", &mut b).unwrap();
}

#[test]
fn export_buffer_at_u16_max_is_not_rejected_by_the_length_gate() {
    let kp = KeyPair::from_ikm(&[12; 32]).unwrap();
    let inf = info(b"app", b"export-boundary").unwrap();
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();

    // Exactly u16::MAX is allowed by the production `>` gate: hpke exports
    // that many bytes successfully, while a >= or == mutation would reject it.
    let mut out = vec![0xa5; u16::MAX as usize];
    export(&inf, kp.private(), &env, b"ctx", &mut out).unwrap();
    assert!(out.iter().filter(|b| **b == 0xa5).count() < out.len());

    let psk = Psk::new(&[13; 32], b"device-1").unwrap();
    let psk_env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();
    let mut psk_out = vec![0x5a; u16::MAX as usize];
    export_psk(&inf, kp.private(), &psk, &psk_env, b"ctx", &mut psk_out).unwrap();
    assert!(psk_out.iter().filter(|b| **b == 0x5a).count() < psk_out.len());
}

#[test]
fn oversized_export_buffer_is_rejected_without_touching_it() {
    let kp = KeyPair::from_ikm(&[12; 32]).unwrap();
    let inf = info(b"app", b"oversized-export").unwrap();
    let env = seal(&inf, kp.public(), b"secret", b"").unwrap();

    let mut out = vec![0xa5; 1 << 16];
    assert_eq!(
        export(&inf, kp.private(), &env, b"ctx", &mut out),
        Err(Error::BadLength)
    );
    assert!(out.iter().all(|&b| b == 0xa5));

    let psk = Psk::new(&[13; 32], b"device-1").unwrap();
    let psk_env = seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let mut out = vec![0x5a; 1 << 16];
    assert_eq!(
        export_psk(&inf, kp.private(), &psk, &psk_env, b"ctx", &mut out),
        Err(Error::BadLength)
    );
    assert!(out.iter().all(|&b| b == 0x5a));
}

#[cfg(feature = "hybrid")]
#[test]
fn hybrid_variants() {
    use wcp_core::hybrid::{
        KeyPair as HybridKeyPair, export as h_export,
        export_authenticated as h_export_authenticated, export_psk as h_export_psk,
        export_psk_authenticated as h_export_psk_authenticated, seal as h_seal,
        seal_psk as h_seal_psk,
    };

    let kp = HybridKeyPair::from_ikm(&[10; 32]).unwrap();
    let inf = info(b"app", b"hybrid-export").unwrap();
    let env = h_seal(&inf, kp.public(), b"secret", b"").unwrap();

    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    h_export(&inf, kp.private(), &env, b"ctx", &mut a).unwrap();
    h_export_authenticated(&inf, kp.private(), &env, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);

    let bad = tamper(env);
    assert_eq!(
        h_export_authenticated(&inf, kp.private(), &bad, b"ctx", &mut b),
        Err(Error::Crypto)
    );
    h_export(&inf, kp.private(), &bad, b"ctx", &mut b).unwrap();

    let psk = Psk::new(&[11; 32], b"device-1").unwrap();
    let env = h_seal_psk(&inf, kp.public(), &psk, b"secret", b"").unwrap();

    let mut c = [0u8; 32];
    let mut d = [0u8; 32];
    h_export_psk(&inf, kp.private(), &psk, &env, b"ctx", &mut c).unwrap();
    h_export_psk_authenticated(&inf, kp.private(), &psk, &env, b"ctx", &mut d).unwrap();
    assert_eq!(c, d);

    let bad = tamper(env);
    assert_eq!(
        h_export_psk_authenticated(&inf, kp.private(), &psk, &bad, b"ctx", &mut d),
        Err(Error::Crypto)
    );
    h_export_psk(&inf, kp.private(), &psk, &bad, b"ctx", &mut d).unwrap();
}
