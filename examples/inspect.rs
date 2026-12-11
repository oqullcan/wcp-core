//! inspect an envelope without decrypting it.
//!
//! parsing is structural: it reads the header and splits the body, but runs no
//! crypto and verifies nothing. use that to read sizes and ids, and to gate
//! `open_capped` with `Metadata::fits` before spending any work on untrusted
//! input.

use wcp_core::{Envelope, Error, KeyPair, info, open_capped, seal};

fn main() {
    // demo only: fixed ikm, never use this for real keys
    let keys = KeyPair::from_ikm(&[0x42; 64]).unwrap();
    let ctx = info(b"inspect", b"record-1").unwrap();
    let bytes = seal(&ctx, keys.public(), b"hello, envelope", b"meta").unwrap();

    // parse without decrypting
    let env = Envelope::parse(&bytes).unwrap();
    let meta = env.metadata();

    // --json prints the metadata as a hand-built JSON object and stops.
    if std::env::args().skip(1).any(|arg| arg == "--json") {
        println!("{{");
        println!("  \"version\": {},", meta.version);
        println!("  \"suite\": {},", meta.suite);
        println!("  \"suite_name\": \"{}\",", meta.suite_name());
        println!("  \"header_len\": {},", meta.header_len);
        println!("  \"enc_len\": {},", meta.enc_len);
        println!("  \"ciphertext_len\": {},", meta.ciphertext_len);
        println!("  \"payload_len\": {},", meta.payload_len);
        println!("  \"overhead\": {},", meta.overhead);
        println!("  \"total\": {},", meta.total);
        println!("  \"min_padding\": {},", meta.min_padding);
        println!("  \"max_padding\": {},", meta.max_padding);
        println!("  \"is_hybrid\": {}", env.is_hybrid());
        println!("}}");
        return;
    }

    println!("metadata:");
    println!("  version:     {}", meta.version);
    println!("  suite:       {}", meta.suite);
    println!("  enc_len:     {}", meta.enc_len);
    println!("  ct_len:      {}", meta.ct_len);
    println!("  payload_len: {}", meta.payload_len);
    println!("  overhead:    {}", meta.overhead);
    println!("  total:       {}", meta.total);
    println!("is_hybrid: {}", env.is_hybrid());

    // gate before opening: fits() requires both the payload and the whole
    // envelope to be within the cap
    let cap = 1 << 20;
    println!("fits({cap}): {}", meta.fits(cap));
    if meta.fits(cap) {
        let plain = open_capped(&ctx, keys.private(), &bytes, b"meta", cap).unwrap();
        println!("opened {} bytes under a {cap} byte cap", plain.len());
    }

    // a cap below the payload length is rejected before any allocation
    let tight = meta.payload_len.saturating_sub(1);
    println!("fits({tight}): {}", meta.fits(tight));
    match open_capped(&ctx, keys.private(), &bytes, b"meta", tight) {
        Err(Error::TooLarge) => println!("open_capped({tight}): too large"),
        other => println!("open_capped({tight}): {:?}", other.map(|p| p.len())),
    }

    #[cfg(feature = "armor")]
    {
        let armored = wcp_core::armor::to_armor(&bytes).unwrap();
        println!("\narmored form ({} chars):", armored.len());
        print!("{armored}");
        let back = wcp_core::armor::from_armor(&armored).unwrap();
        assert_eq!(back, bytes);
        println!("dearmored back to {} bytes", back.len());
    }

    #[cfg(feature = "text")]
    {
        let pk_text = keys.public().to_text();
        let sk_text = keys.private().to_text();
        println!(
            "\npublic key text ({} chars, {}..{}):",
            pk_text.len(),
            &pk_text[..12],
            &pk_text[pk_text.len() - 6..]
        );
        println!("private key text: {sk_text}");

        // text is a lossless round trip for both key kinds
        assert_eq!(
            &wcp_core::PublicKey::from_text(&pk_text).unwrap(),
            keys.public()
        );
        assert_eq!(
            wcp_core::PrivateKey::from_text(&sk_text).unwrap().as_seed(),
            keys.private().as_seed(),
        );
        println!("both key texts decode back to the same keys");
    }
}
