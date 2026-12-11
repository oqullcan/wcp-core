#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{Envelope, Error, TAG_LEN, VERSION, info_into};

fuzz_target!(|data: &[u8]| {
    match Envelope::parse(data) {
        Ok(env) => {
            assert_eq!(env.version(), VERSION);
            assert!(env.ct().len() >= TAG_LEN);
            let _ = env.suite();
            let _ = env.enc().len();
            let _ = env.ct().len();

            let meta = env.metadata();
            assert_eq!(meta.total, data.len());
            assert_eq!(meta.enc_len, env.enc().len());
            assert_eq!(meta.ct_len, env.ct().len());
            assert_eq!(meta.overhead + meta.payload_len, meta.total);

            // a successful parse must round-trip exactly
            assert_eq!(env.encode(), data);
            assert_eq!(Envelope::parse(&env.encode()).unwrap(), env);
        }
        // parse has three documented failure variants and no others
        Err(err) => assert!(
            matches!(err, Error::BadVersion | Error::BadSuite | Error::BadLength),
            "undocumented parse error: {err:?}"
        ),
    }

    let mut buf = [0u8; 64];
    if data.len() >= 2 {
        let split = data[0] as usize % data.len();
        let (prefix, context) = data[1..].split_at(split.min(data[1..].len()));
        match info_into(&mut buf, prefix, context) {
            Ok(n) => {
                assert_eq!(n, 2 + prefix.len() + context.len());
                assert_eq!(&buf[..2], &(prefix.len() as u16).to_be_bytes());
                assert_eq!(&buf[2..2 + prefix.len()], prefix);
                assert_eq!(&buf[2 + prefix.len()..n], context);
            }
            Err(err) => {
                assert_eq!(err, Error::BadLength);
                // only a too-small buffer can fail here
                assert!(2 + prefix.len() + context.len() > buf.len());
            }
        }
    }
});
