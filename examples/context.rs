use wcp_core::{KeyPair, info, open, seal};

fn main() {
    // demo only: fixed ikm, never use this for real keys
    let keys = KeyPair::from_ikm(&[0x42; 32]).unwrap();
    let ctx = info(b"myapp/orders", b"order-42").unwrap();

    let env = seal(&ctx, keys.public(), b"payload", b"version=1").unwrap();
    let plain = open(&ctx, keys.private(), &env, b"version=1").unwrap();

    assert_eq!(plain, b"payload");
}
