//! passphrase to psk, with the host/library split.
//!
//! the library does no i/o. the host reads the passphrase, derives a key and
//! builds a [`Psk`]; the library only seals and opens.

use hpke::kdf::{Kdf, KdfShake128};
use wcp_core::{KeyPair, Psk, info, open_psk_owned, seal_psk};
use zeroize::Zeroizing;

const ID: &[u8] = b"passphrase-v1";
const SALT: &[u8] = b"example salt: store it next to the envelope";
const ROUNDS: u32 = 100_000;

/// fake terminal read. a real host reads from `/dev/tty` or `CONIN$`/`CONOUT$`
/// with echo off, caps the length, strips trailing crlf and treats empty input
/// as cancel.
fn read_passphrase() -> Option<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(b"correct horse battery staple".to_vec());
    while matches!(buf.last(), Some(b'\r' | b'\n')) {
        buf.pop();
    }
    if buf.is_empty() { None } else { Some(buf) }
}

/// placeholder kdf: iterated shake128 with a round count standing in for a
/// work factor. use a real memory-hard KDF (argon2id) in production.
fn derive_key(passphrase: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    <KdfShake128 as Kdf>::extract_and_expand(passphrase, b"wcp-passphrase-v1", salt, &mut *key)
        .expect("32 bytes is a valid kdf output");
    for i in 0..ROUNDS {
        let mut next = Zeroizing::new([0u8; 32]);
        <KdfShake128 as Kdf>::extract_and_expand(
            &*key,
            b"wcp-passphrase-v1",
            &i.to_le_bytes(),
            &mut *next,
        )
        .expect("32 bytes is a valid kdf output");
        *key = *next;
    }
    key
}

fn main() {
    let keys = KeyPair::generate();
    // bind the mode and suite in the info prefix.
    let ctx = info(b"wcp-psk-v1:myapp", b"record-1").unwrap();

    let passphrase = read_passphrase().expect("cancelled");
    let key = derive_key(&passphrase, SALT);
    // the psk borrows key; key outlives it.
    let psk = Psk::new(&key[..], ID).unwrap();

    let env = seal_psk(&ctx, keys.public(), &psk, b"payload", b"aad").unwrap();
    let plain = open_psk_owned(&ctx, keys.private(), &psk, &env, b"aad").unwrap();
    assert_eq!(&*plain, b"payload");
    println!("sealed {} bytes, opened {} bytes", env.len(), plain.len());

    // psk, key, passphrase and plaintext are all zeroized on drop.
}
