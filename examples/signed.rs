use wcp_core::{
    KeyPair, info, open, seal,
    sig::{KeyPair as SigKeyPair, verify},
};

// encrypt-then-sign: bind context, recipient key, aad and the envelope.
fn signed_data(ctx: &[u8], recipient: &[u8], aad: &[u8], env: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [ctx, recipient, aad, env] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn main() {
    let recipient = KeyPair::generate();
    let sender = SigKeyPair::from_seed(&[7; 32]).unwrap();
    let vk = sender.verifying_key();

    let ctx = info(b"myapp", b"signed-record").unwrap();
    let aad = b"record-1";
    let env = seal(&ctx, recipient.public(), b"payload", aad).unwrap();

    let data = signed_data(&ctx, recipient.public().as_bytes(), aad, &env);
    let signature = sender.sign(&data);

    // receiver: verify before decrypting.
    let check = signed_data(&ctx, recipient.public().as_bytes(), aad, &env);
    verify(&vk, &check, &signature).unwrap();

    let plain = open(&ctx, recipient.private(), &env, aad).unwrap();
    assert_eq!(plain, b"payload");
}
