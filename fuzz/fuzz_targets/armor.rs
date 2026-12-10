#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::armor::{armor_into, dearmor_into, from_armor, to_armor};

// bounded output buffer: decoding never writes past it
const OUT: usize = 4096;
// armor expands ~4/3 plus markers and line breaks
const TEXT: usize = OUT * 2;

fuzz_target!(|data: &[u8]| {
    let mut out = [0u8; OUT];
    match dearmor_into(data, &mut out) {
        // only Ok or Err: a panic here is the bug we are looking for
        Ok(n) => {
            // canonicality oracle: re-armor the decoded bytes and dearmor
            // again, which must give exactly the same bytes
            let mut text = [0u8; TEXT];
            let m = armor_into(&out[..n], &mut text)
                .expect("a decoded block must fit the armor buffer");
            let mut again = [0u8; OUT];
            let k = dearmor_into(&text[..m], &mut again).expect("canonical armor must dearmor");
            assert_eq!(&again[..k], &out[..n]);
        }
        Err(_) => {}
    }

    // alloc path: from_armor takes utf-8 text
    if let Ok(text) = core::str::from_utf8(data) {
        if let Ok(bytes) = from_armor(text) {
            // the same canonicality oracle through the allocating api
            let armored = to_armor(&bytes).expect("decoded bytes must armor");
            let again = from_armor(&armored).expect("canonical armor must dearmor");
            assert_eq!(again, bytes);

            // when the bounded buffer is large enough both paths must agree
            if bytes.len() <= OUT {
                let mut out2 = [0u8; OUT];
                let n = dearmor_into(data, &mut out2).expect("dearmor must agree");
                assert_eq!(&out2[..n], bytes.as_slice());
            }
        }
    }
});
