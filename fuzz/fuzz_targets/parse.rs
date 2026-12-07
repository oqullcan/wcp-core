#![no_main]

use libfuzzer_sys::fuzz_target;
use wcp_core::{Envelope, write_info};

fuzz_target!(|data: &[u8]| {
    if let Ok(env) = Envelope::parse(data) {
        let _ = env.version();
        let _ = env.suite();
        let _ = env.enc().len();
        let _ = env.ct().len();
    }

    let mut buf = [0u8; 64];
    if data.len() >= 2 {
        let split = data[0] as usize % data.len();
        let (prefix, context) = data[1..].split_at(split.min(data[1..].len()));
        let _ = write_info(&mut buf, prefix, context);
    }
});
