#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wcp_core::text::{TextKey, abbreviate, parse_many, parse_many_at};
use wcp_core::{Error, KeyPair, PrivateKey, PublicKey};

// key text is short; skip huge inputs to keep each run cheap
const MAX: usize = 4096;

// every text parser only reports these variants
fn documented(err: Error) -> bool {
    matches!(
        err,
        Error::BadLength | Error::BadKey | Error::BadVersion | Error::BadSuite
    )
}

fn roundtrip_public(pk: &PublicKey) {
    let text = pk.to_text();
    let again = PublicKey::from_text(&text).expect("canonical public text must decode");
    assert_eq!(again.as_bytes(), pk.as_bytes());

    let mut buf = vec![0u8; text.len()];
    let n = pk
        .to_text_into(&mut buf)
        .expect("exactly sized text buffer must fit");
    assert_eq!(&buf[..n], text.as_bytes());

    let mut raw = vec![0u8; wcp_core::PUBLIC_LEN];
    let n = PublicKey::from_text_into(&text, &mut raw).expect("raw buffer must fit");
    assert_eq!(n, wcp_core::PUBLIC_LEN);
    assert_eq!(&raw[..n], pk.as_bytes());
}

fn roundtrip_secret(sk: &PrivateKey) {
    let text = sk.to_text();
    let secret = sk.to_text_secret();
    assert_eq!(secret.as_str(), text.as_str());

    let again = PrivateKey::from_text(&text).expect("canonical secret text must decode");
    assert_eq!(again.as_seed(), sk.as_seed());

    let mut buf = vec![0u8; text.len()];
    let n = sk
        .to_text_into(&mut buf)
        .expect("exactly sized text buffer must fit");
    assert_eq!(&buf[..n], text.as_bytes());

    let mut raw = vec![0u8; wcp_core::PRIVATE_SEED_LEN];
    let n = PrivateKey::from_text_into(&text, &mut raw).expect("raw buffer must fit");
    assert_eq!(n, wcp_core::PRIVATE_SEED_LEN);
    assert_eq!(&raw[..n], sk.as_seed());
}

fn roundtrip_hybrid_public(pk: &wcp_core::hybrid::PublicKey) {
    let text = pk.to_text();
    let again =
        wcp_core::hybrid::PublicKey::from_text(&text).expect("canonical hybrid public text");

    let mut buf = vec![0u8; text.len()];
    let n = pk
        .to_text_into(&mut buf)
        .expect("exactly sized text buffer must fit");
    assert_eq!(&buf[..n], text.as_bytes());

    let mut raw = vec![0u8; wcp_core::hybrid::PUBLIC_LEN];
    let n =
        wcp_core::hybrid::PublicKey::from_text_into(&text, &mut raw).expect("raw buffer must fit");
    assert_eq!(n, wcp_core::hybrid::PUBLIC_LEN);
    assert_eq!(&raw[..n], again.as_bytes());
}

fn roundtrip_hybrid_secret(sk: &wcp_core::hybrid::PrivateKey) {
    let text = sk.to_text();
    let secret = sk.to_text_secret();
    assert_eq!(secret.as_str(), text.as_str());

    let again =
        wcp_core::hybrid::PrivateKey::from_text(&text).expect("canonical hybrid secret text");
    assert_eq!(again.as_seed(), sk.as_seed());

    let mut buf = vec![0u8; text.len()];
    let n = sk
        .to_text_into(&mut buf)
        .expect("exactly sized text buffer must fit");
    assert_eq!(&buf[..n], text.as_bytes());

    let mut raw = vec![0u8; wcp_core::hybrid::PRIVATE_SEED_LEN];
    let n =
        wcp_core::hybrid::PrivateKey::from_text_into(&text, &mut raw).expect("raw buffer must fit");
    assert_eq!(n, wcp_core::hybrid::PRIVATE_SEED_LEN);
    assert_eq!(&raw[..n], sk.as_seed());
}

fn check_public(text: &str) {
    match PublicKey::from_text(text) {
        Ok(pk) => roundtrip_public(&pk),
        Err(err) => assert!(documented(err), "undocumented public text error: {err:?}"),
    }
    let mut raw = vec![0u8; wcp_core::PUBLIC_LEN];
    match PublicKey::from_text_into(text, &mut raw) {
        Ok(n) => assert_eq!(n, wcp_core::PUBLIC_LEN),
        Err(err) => assert!(documented(err), "undocumented public into error: {err:?}"),
    }
    // too small for any key: always a length error, before parsing
    let mut small = [0u8; 8];
    assert_eq!(
        PublicKey::from_text_into(text, &mut small),
        Err(Error::BadLength)
    );
}

fn check_secret(text: &str) {
    match PrivateKey::from_text(text) {
        Ok(sk) => roundtrip_secret(&sk),
        Err(err) => assert!(documented(err), "undocumented secret text error: {err:?}"),
    }
    let mut raw = vec![0u8; wcp_core::PRIVATE_SEED_LEN];
    match PrivateKey::from_text_into(text, &mut raw) {
        Ok(n) => assert_eq!(n, wcp_core::PRIVATE_SEED_LEN),
        Err(err) => assert!(documented(err), "undocumented secret into error: {err:?}"),
    }
    let mut small = [0u8; 8];
    assert_eq!(
        PrivateKey::from_text_into(text, &mut small),
        Err(Error::BadLength)
    );
}

fn check_hybrid_public(text: &str) {
    match wcp_core::hybrid::PublicKey::from_text(text) {
        Ok(pk) => roundtrip_hybrid_public(&pk),
        Err(err) => assert!(documented(err), "undocumented hybrid public error: {err:?}"),
    }
    let mut raw = vec![0u8; wcp_core::hybrid::PUBLIC_LEN];
    match wcp_core::hybrid::PublicKey::from_text_into(text, &mut raw) {
        Ok(n) => assert_eq!(n, wcp_core::hybrid::PUBLIC_LEN),
        Err(err) => assert!(documented(err), "undocumented hybrid public into: {err:?}"),
    }
}

fn check_hybrid_secret(text: &str) {
    match wcp_core::hybrid::PrivateKey::from_text(text) {
        Ok(sk) => roundtrip_hybrid_secret(&sk),
        Err(err) => assert!(documented(err), "undocumented hybrid secret error: {err:?}"),
    }
    let mut raw = vec![0u8; wcp_core::hybrid::PRIVATE_SEED_LEN];
    match wcp_core::hybrid::PrivateKey::from_text_into(text, &mut raw) {
        Ok(n) => assert_eq!(n, wcp_core::hybrid::PRIVATE_SEED_LEN),
        Err(err) => assert!(documented(err), "undocumented hybrid secret into: {err:?}"),
    }
}

fn roundtrip_key(key: &TextKey) {
    match key {
        TextKey::Public(pk) => roundtrip_public(pk),
        TextKey::Secret(sk) => roundtrip_secret(sk),
    }
}

fn check_many(input: &str) {
    match parse_many(input) {
        Ok(keys) => {
            assert!(!keys.is_empty(), "a successful parse cannot be empty");
            for key in &keys {
                roundtrip_key(key);
            }
            let at = parse_many_at(input).expect("parse_many_at must agree on success");
            assert_eq!(at.len(), keys.len());
        }
        Err(err) => {
            assert!(documented(err), "undocumented multi-key error: {err:?}");
            match parse_many_at(input) {
                Ok(_) => panic!("parse_many_at succeeded where parse_many failed"),
                Err((line, at)) => {
                    assert_eq!(at, err);
                    // line 0 means the whole input, otherwise a real line
                    assert!(
                        line == 0 || line <= input.lines().count(),
                        "line {line} out of range for {} lines",
                        input.lines().count()
                    );
                }
            }
        }
    }
}

fn check_abbreviate(text: &str) {
    let mut out = String::new();
    abbreviate(text, &mut out).expect("writing to a string cannot fail");
    if text.chars().count() <= 60 {
        assert_eq!(out, text);
    } else {
        assert!(out.contains("[...]"), "long text must be elided: {out:?}");
        assert!(
            out.chars().count() < text.chars().count(),
            "abbreviated text must be shorter"
        );
    }
}

// one fixed, valid key line so parse_many always sees real multi-line input
fn sample_public() -> &'static str {
    static SAMPLE: OnceLock<String> = OnceLock::new();
    SAMPLE.get_or_init(|| {
        KeyPair::from_ikm(&[0x42; 64])
            .expect("fixed ikm must derive a key pair")
            .public()
            .to_text()
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX {
        return;
    }

    // valid utf-8 goes in as &str; otherwise the string path cannot run, but
    // a lossy conversion still exercises the decoder on the same bytes
    let lossy;
    let text = match core::str::from_utf8(data) {
        Ok(s) => s,
        Err(_) => {
            lossy = String::from_utf8_lossy(data);
            lossy.as_ref()
        }
    };

    // no panic on arbitrary input; on Ok the canonical text must roundtrip
    check_public(text);
    check_secret(text);
    check_hybrid_public(text);
    check_hybrid_secret(text);
    check_many(text);
    check_abbreviate(text);

    // force the multi-line path: a valid line, then arbitrary text
    let multi = format!("{}\n{}\n", sample_public(), text);
    check_many(&multi);
});
