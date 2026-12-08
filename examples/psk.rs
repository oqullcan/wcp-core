use wcp_core::{KeyPair, Psk, info, open_psk, seal_psk};

fn main() {
    let keys = KeyPair::generate();
    let ctx = info(b"myapp", b"psk-record").unwrap();
    // demo only: fixed psk, never use this for real keys
    let psk = Psk::new(&[0x42; 32], b"device-1").unwrap();

    let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"aad").unwrap();
    let plain = open_psk(&ctx, keys.private(), &psk, &env, b"aad").unwrap();

    assert_eq!(plain, b"payload");
}
