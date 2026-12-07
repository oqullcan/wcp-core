use wcp_core::{
    hybrid::{KeyPair, open, seal},
    info,
};

fn main() {
    let keys = KeyPair::generate();
    let ctx = info(b"myapp", b"hybrid-record").unwrap();

    let env = seal(&ctx, keys.public(), b"payload", b"aad").unwrap();
    let plain = open(&ctx, keys.private(), &env, b"aad").unwrap();

    assert_eq!(plain, b"payload");
}
