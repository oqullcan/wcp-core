use wcp_core::{KeyPair, info, open, seal};

fn main() {
    let keys = KeyPair::from_ikm(b"fixed seed for demo").unwrap();
    let ctx = info(b"myapp/orders", b"order-42").unwrap();

    let env = seal(&ctx, keys.public(), b"payload", b"version=1").unwrap();
    let plain = open(&ctx, keys.private(), &env, b"version=1").unwrap();

    assert_eq!(plain, b"payload");
}
