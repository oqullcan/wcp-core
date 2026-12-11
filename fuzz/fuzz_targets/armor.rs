#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::Error;
use wcp_core::armor::{armor_into, armor_len, dearmor_into, from_armor, max_decoded_len, to_armor};

// cap the bounded buffer so one huge input cannot make a run expensive
const MAX: usize = 1 << 20;

fn documented(err: Error) -> bool {
    matches!(err, Error::BadArmor | Error::BadLength)
}

fuzz_target!(|data: &[u8]| {
    // size the bounded buffer from the input, so larger inputs reach the
    // bounded path instead of always failing at a fixed 4096
    let out_len = max_decoded_len(data.len()).min(MAX);
    let mut out = vec![0u8; out_len];
    match dearmor_into(data, &mut out) {
        Ok(n) => {
            // canonicality oracle: re-armor the decoded bytes and dearmor
            // again, which must give exactly the same bytes
            let mut text = vec![0u8; armor_len(n)];
            let m = armor_into(&out[..n], &mut text)
                .expect("a decoded block must fit the armor buffer");
            let mut again = vec![0u8; n];
            let k = dearmor_into(&text[..m], &mut again).expect("canonical armor must dearmor");
            assert_eq!(&again[..k], &out[..n]);
        }
        Err(err) => assert!(documented(err), "undocumented dearmor error: {err:?}"),
    }

    // alloc path: from_armor takes utf-8 text
    if let Ok(text) = core::str::from_utf8(data) {
        match from_armor(text) {
            Ok(bytes) => {
                // the same canonicality oracle through the allocating api
                let armored = to_armor(&bytes).expect("decoded bytes must armor");
                let again = from_armor(&armored).expect("canonical armor must dearmor");
                assert_eq!(again, bytes);

                // when the bounded buffer is large enough both paths must agree
                if bytes.len() <= out_len {
                    let mut out2 = vec![0u8; out_len];
                    let n = dearmor_into(data, &mut out2).expect("dearmor must agree");
                    assert_eq!(&out2[..n], bytes.as_slice());
                }

                // one byte short must fail with a length error, not panics
                if !bytes.is_empty() {
                    let mut small = vec![0u8; bytes.len() - 1];
                    assert_eq!(dearmor_into(data, &mut small), Err(Error::BadLength));
                }
            }
            Err(err) => assert!(documented(err), "undocumented from_armor error: {err:?}"),
        }
    }
});
