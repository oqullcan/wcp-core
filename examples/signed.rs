use wcp_core::{
    KeyPair, info, open, seal,
    sig::{KeyPair as SigKeyPair, verify_with_context},
};

const LABEL: &[u8] = b"wcp-core signed envelope v1";

// encrypt-then-sign: bind context, recipient key, aad and the envelope.
// length prefixes keep the parts unambiguous; the label is the fips 204
// context string, not part of the signed data.
fn signed_data(ctx: &[u8], recipient: &[u8], aad: &[u8], env: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [ctx, recipient, aad, env] {
        // parts are in-memory records, well under 4 gib by design
        let len = u32::try_from(part.len()).expect("part fits u32");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn main() {
    let recipient = KeyPair::generate();
    // demo only: fixed seed, never use this for real keys
    let sender = SigKeyPair::from_seed(&[7; 32]).unwrap();
    let vk = sender.verifying_key();

    let ctx = info(b"myapp", b"signed-record").unwrap();
    let aad = b"record-1";
    let env = seal(&ctx, recipient.public(), b"payload", aad).unwrap();

    let data = signed_data(&ctx, recipient.public().as_bytes(), aad, &env);
    let signature = sender.sign_with_context(&data, LABEL).unwrap();

    // receiver: the verifying key must come from a trusted source, not from
    // the message. verify before decrypting.
    let check = signed_data(&ctx, recipient.public().as_bytes(), aad, &env);
    verify_with_context(&vk, &check, LABEL, &signature).unwrap();

    let plain = open(&ctx, recipient.private(), &env, aad).unwrap();
    assert_eq!(plain, b"payload");
}
