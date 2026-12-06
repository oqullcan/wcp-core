use wcp_core::{KeyPair, info, open, seal};

fn main() {
    let keys = KeyPair::generate();
    let ctx = info(b"myapp", b"message-1").unwrap();

    let env = seal(&ctx, keys.public(), b"hello", b"meta").unwrap();
    let plain = open(&ctx, keys.private(), &env, b"meta").unwrap();

    assert_eq!(plain, b"hello");
}
