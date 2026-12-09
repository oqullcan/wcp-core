// generic roundtrip and tamper checks shared by the base and hybrid suites.

// only a subset of the integration tests use these helpers.
#![allow(dead_code)]

pub trait Fixture {
    fn suite(&self) -> u8;
    fn seal(&self, info: &[u8], pt: &[u8], aad: &[u8]) -> Result<Vec<u8>, wcp_core::Error>;
    fn open(&self, info: &[u8], env: &[u8], aad: &[u8]) -> Result<Vec<u8>, wcp_core::Error>;
}

pub fn roundtrip<F: Fixture>(f: &F, info: &[u8]) {
    let pt = b"secret";
    let env = f.seal(info, pt, b"aad").unwrap();
    assert_eq!(env[1], f.suite());
    assert_eq!(f.open(info, &env, b"aad").unwrap(), pt);
}

pub fn tamper_rejected<F: Fixture>(f: &F, info: &[u8]) {
    let mut env = f.seal(info, b"secret", b"aad").unwrap();
    let last = env.len() - 1;
    env[last] ^= 1;
    assert_eq!(f.open(info, &env, b"aad"), Err(wcp_core::Error::Crypto));

    let env = f.seal(info, b"secret", b"aad").unwrap();
    assert_eq!(f.open(info, &env, b"other"), Err(wcp_core::Error::Crypto));
}
