#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::Error;
use wcp_core::sig::{KeyPair, SIG_LEN, VERIFY_LEN, verify, verify_with_context};

// verify only reports these variants
fn documented(err: Error) -> bool {
    matches!(err, Error::BadLength | Error::BadKey | Error::BadSignature)
}

fn exact(len: usize, data: &[u8], offset: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    if !data.is_empty() {
        for (i, b) in out.iter_mut().enumerate() {
            *b = data[(i + offset) % data.len()];
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    // split the input into a message and a context; the context half can be
    // longer than the 255-byte fips 204 limit
    let split = if data.is_empty() {
        0
    } else {
        data[0] as usize % data.len()
    };
    let (msg, context) = data.split_at(split);

    // arbitrary slices: length checks and error paths, never a panic
    match verify(data, data, data) {
        Ok(()) => {}
        Err(err) => assert!(documented(err), "undocumented verify error: {err:?}"),
    }
    match verify_with_context(data, msg, context, data) {
        Ok(()) => {}
        Err(err) => assert!(documented(err), "undocumented verify_with_context: {err:?}"),
    }

    // exact-length key and signature buffers filled from arbitrary bytes, so
    // the ml-dsa decode and verify paths run for every input
    let public = exact(VERIFY_LEN, data, 0);
    let signature = exact(SIG_LEN, data, 1);
    match verify(&public, msg, &signature) {
        Ok(()) => {}
        Err(err) => assert!(documented(err), "undocumented exact verify error: {err:?}"),
    }
    match verify_with_context(&public, msg, context, &signature) {
        Ok(()) => {}
        Err(err) => assert!(
            documented(err),
            "undocumented exact context verify: {err:?}"
        ),
    }

    // sign -> verify roundtrip with a fixed key, with and without context
    let keys = KeyPair::from_seed(&[0x42; 32]).expect("fixed seed must parse");
    let vk = keys.verifying_key();

    match keys.sign_with_context(msg, context) {
        Ok(sig) => {
            assert!(context.len() <= 255);
            verify_with_context(&vk, msg, context, &sig)
                .expect("a fresh signature must verify in its context");
        }
        Err(err) => {
            assert_eq!(err, Error::BadLength);
            assert!(context.len() > 255);
        }
    }

    // an over-long context is always a length error, never a panic
    let long = vec![0x5a; 256];
    assert_eq!(keys.sign_with_context(msg, &long), Err(Error::BadLength));
    assert_eq!(
        verify_with_context(&vk, msg, &long, &signature),
        Err(Error::BadLength)
    );
});
