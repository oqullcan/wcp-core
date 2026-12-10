#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{PrivateKey, PublicKey};

// key text is short; skip huge inputs to keep each run cheap
const MAX: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX {
        return;
    }

    // valid utf-8 goes in as &str; otherwise the string path cannot run, but
    // a lossy conversion still exercises the decoder on the same bytes
    let lossy;
    let text = match core::str::from_utf8(data) {
        Ok(s) => s,
        Err(_) => {
            lossy = String::from_utf8_lossy(data);
            lossy.as_ref()
        }
    };

    // no panic on arbitrary input; on Ok the canonical text must roundtrip
    if let Ok(pk) = PublicKey::from_text(text) {
        let again = PublicKey::from_text(&pk.to_text()).expect("canonical public text must decode");
        assert_eq!(again.as_bytes(), pk.as_bytes());
    }
    if let Ok(sk) = PrivateKey::from_text(text) {
        let again = PrivateKey::from_text(&sk.to_text()).expect("canonical secret text must decode");
        assert_eq!(again.as_seed(), sk.as_seed());
    }
});
