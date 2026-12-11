#![cfg(feature = "text")]

use wcp_core::text::{TextKey, parse_many, parse_many_at};
use wcp_core::{Error, KeyPair, PRIVATE_SEED_LEN, PUBLIC_LEN, PrivateKey, PublicKey};

fn keys() -> KeyPair {
    KeyPair::from_ikm(&[0x42; 32]).unwrap()
}

#[test]
fn public_roundtrip() {
    let keys = keys();
    let text = keys.public().to_text();
    assert!(text.starts_with("wcp1"), "public prefix is lowercase wcp");
    let parsed = PublicKey::from_text(&text).unwrap();
    assert_eq!(&parsed, keys.public());
    // canonical re-encode is byte for byte the input.
    assert_eq!(parsed.to_text(), text);

    let mut buf = [0u8; 4096];
    let n = keys.public().to_text_into(&mut buf).unwrap();
    assert_eq!(&buf[..n], text.as_bytes());

    let mut raw = [0u8; PUBLIC_LEN];
    let n = PublicKey::from_text_into(&text, &mut raw).unwrap();
    assert_eq!(n, PUBLIC_LEN);
    assert_eq!(&raw, keys.public().as_bytes());

    let mut small = [0u8; 8];
    assert_eq!(
        PublicKey::from_text_into(&text, &mut small),
        Err(Error::BadLength)
    );
    let mut small = [0u8; 8];
    assert_eq!(
        keys.public().to_text_into(&mut small),
        Err(Error::BadLength)
    );
}

#[test]
fn private_roundtrip() {
    let keys = keys();
    let text = keys.private().to_text();
    assert!(
        text.starts_with("WCP-SECRET-KEY-1"),
        "secret prefix is uppercase"
    );
    assert_eq!(
        PrivateKey::from_text(&text).unwrap().as_seed(),
        keys.private().as_seed()
    );

    let mut raw = [0u8; PRIVATE_SEED_LEN];
    let n = PrivateKey::from_text_into(&text, &mut raw).unwrap();
    assert_eq!(n, PRIVATE_SEED_LEN);
    assert_eq!(&raw, keys.private().as_seed());
    raw.fill(0);
}

#[test]
fn wrong_prefix() {
    let text = keys().public().to_text();
    let bad = format!("wcz{}", &text[3..]);
    assert_eq!(PublicKey::from_text(&bad), Err(Error::BadKey));

    let text = keys().private().to_text();
    let bad = format!("wcp{}", &text[text.find('1').unwrap()..]);
    assert_eq!(PrivateKey::from_text(&bad).err(), Some(Error::BadKey));
}

#[test]
fn bad_checksum() {
    let text = keys().public().to_text();
    let mut bytes = text.into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'q' { b'p' } else { b'q' };
    let bad = String::from_utf8(bytes).unwrap();
    assert_eq!(PublicKey::from_text(&bad), Err(Error::BadKey));
}

#[test]
fn mixed_case() {
    let text = keys().public().to_text();
    let mixed = format!("{}{}", text[..1].to_ascii_uppercase(), &text[1..]);
    assert_eq!(PublicKey::from_text(&mixed), Err(Error::BadKey));

    let text = keys().private().to_text();
    let mixed = format!("{}{}", text[..1].to_ascii_lowercase(), &text[1..]);
    assert_eq!(PrivateKey::from_text(&mixed).err(), Some(Error::BadKey));
}

#[test]
fn canonical_case_is_required() {
    let keys = keys();
    let public = keys.public().to_text();
    let private = keys.private().to_text();

    // canonical case: lowercase public, uppercase secret.
    assert_eq!(&PublicKey::from_text(&public).unwrap(), keys.public());
    assert_eq!(
        PrivateKey::from_text(&private).unwrap().as_seed(),
        keys.private().as_seed()
    );

    // uniform but non-canonical case is rejected.
    assert_eq!(
        PublicKey::from_text(&public.to_ascii_uppercase()),
        Err(Error::BadKey)
    );
    assert_eq!(
        PrivateKey::from_text(&private.to_ascii_lowercase()).err(),
        Some(Error::BadKey)
    );

    // mixed case is rejected.
    let mixed_public = format!("{}{}", public[..1].to_ascii_uppercase(), &public[1..]);
    assert_eq!(PublicKey::from_text(&mixed_public), Err(Error::BadKey));
    let mixed_private = format!("{}{}", private[..1].to_ascii_lowercase(), &private[1..]);
    assert_eq!(
        PrivateKey::from_text(&mixed_private).err(),
        Some(Error::BadKey)
    );
}

#[test]
fn surrounding_whitespace_is_rejected() {
    let text = keys().public().to_text();
    for bad in [
        format!(" {text}"),
        format!("\n{text}"),
        format!("{text}\n"),
        format!("{text}\r\n"),
    ] {
        assert_eq!(PublicKey::from_text(&bad), Err(Error::BadKey), "{bad:?}");
    }
}

#[test]
fn truncation_and_trailing_junk() {
    let text = keys().public().to_text();
    assert_eq!(
        PublicKey::from_text(&text[..text.len() - 1]),
        Err(Error::BadKey)
    );
    assert_eq!(
        PublicKey::from_text(&format!("{text}q")),
        Err(Error::BadKey)
    );
    // cut inside the payload but keep a plausible suffix.
    let short = format!("{}{}", &text[..20], &text[30..]);
    assert!(PublicKey::from_text(&short).is_err());
}

#[test]
fn single_character_flip() {
    let text = keys().public().to_text();
    let mut bytes = text.into_bytes();
    let i = bytes.len() / 2;
    bytes[i] = if bytes[i] == b'q' { b'p' } else { b'q' };
    let bad = String::from_utf8(bytes).unwrap();
    assert_eq!(PublicKey::from_text(&bad), Err(Error::BadKey));
}

// non-ascii input must be a typed error, never a panic (e.g. a char boundary
// or charset lookup on multi-byte utf-8).
fn assert_bad_key_no_panic(case: &str) {
    match std::panic::catch_unwind(|| PublicKey::from_text(case)) {
        Ok(res) => assert_eq!(res, Err(Error::BadKey), "from_text {case:?}"),
        Err(_) => panic!("from_text panicked on {case:?}"),
    }
    match std::panic::catch_unwind(|| {
        let mut out = [0u8; PUBLIC_LEN];
        PublicKey::from_text_into(case, &mut out)
    }) {
        Ok(res) => assert_eq!(res, Err(Error::BadKey), "from_text_into {case:?}"),
        Err(_) => panic!("from_text_into panicked on {case:?}"),
    }
}

#[test]
fn non_ascii_is_rejected_without_panic() {
    let text = keys().public().to_text();
    let cases = [
        "\u{212a}".to_string(),
        "AA3100AC\u{212a}".to_string(),
        "AA3100AC\u{212A}".to_string(),
        "AA3100AC\u{212A}qqqqqq".to_string(),
        format!("{}\u{ff11}{}", &text[..10], &text[10..]),
    ];
    for case in cases {
        assert_bad_key_no_panic(&case);
    }
}

// a key line is a few kib at most; longer input is rejected before decoding.
#[test]
fn oversized_text_is_rejected_before_decoding() {
    let text = keys().public().to_text();

    // at the cap but with a broken checksum: still a key error.
    let mut within = text.clone();
    within.push_str(&"q".repeat(4096 - within.len()));
    assert_eq!(within.len(), 4096);
    assert_eq!(PublicKey::from_text(&within), Err(Error::BadKey));

    // one byte over the cap: bad length, before any bech32 work.
    let over = format!("{within}q");
    assert_eq!(over.len(), 4097);
    assert_eq!(PublicKey::from_text(&over), Err(Error::BadLength));
    let mut raw = [0u8; PUBLIC_LEN];
    assert_eq!(
        PublicKey::from_text_into(&over, &mut raw),
        Err(Error::BadLength)
    );
}

// an error must never echo a run of the key text it failed to parse (mirrors
// age's TestParseErrorsAreNotSecrets).
#[test]
fn parse_errors_are_not_secrets() {
    const RUN: usize = 17;
    let secret = keys().private().to_text();
    assert!(secret.len() > RUN);

    let mut mutants = Vec::new();
    for i in 0..secret.len() {
        // one changed character.
        let mut bytes = secret.clone().into_bytes();
        bytes[i] = if bytes[i] == b'Q' { b'P' } else { b'Q' };
        mutants.push(String::from_utf8(bytes).unwrap());
        // truncated.
        mutants.push(secret[..i].to_string());
        // trailing junk.
        mutants.push(format!("{}q", &secret[..i]));
    }

    let mut errors = 0usize;
    for mutant in mutants {
        let Err(err) = PrivateKey::from_text(&mutant) else {
            continue;
        };
        errors += 1;
        let message = err.to_string();
        for window in secret.as_bytes().windows(RUN) {
            let run = std::str::from_utf8(window).unwrap();
            assert!(!message.contains(run), "error {message:?} leaks {run:?}");
        }
    }
    assert!(errors > 0);
}

#[test]
fn secret_text_is_zeroizing() {
    let keys = keys();
    let plain = keys.private().to_text();
    let secret = keys.private().to_text_secret();
    assert_eq!(secret.as_str(), plain);
    // derefs through zeroizing to str.
    let as_str: &str = &secret;
    assert_eq!(as_str, plain);
}

#[test]
fn parse_many_mixed_with_comments_and_crlf() {
    let keys = keys();
    let input = format!(
        "# a comment\n\n{}\r\n   \n{}\r\n# trailing\n",
        keys.public().to_text(),
        keys.private().to_text()
    );
    let parsed = parse_many(&input).unwrap();
    assert_eq!(parsed.len(), 2);
    match &parsed[0] {
        TextKey::Public(key) => assert_eq!(key, keys.public()),
        TextKey::Secret(_) => panic!("expected a public key"),
    }
    match &parsed[1] {
        TextKey::Secret(key) => assert_eq!(key.as_seed(), keys.private().as_seed()),
        TextKey::Public(_) => panic!("expected a secret key"),
    }
}

#[test]
fn parse_many_requires_canonical_case() {
    let keys = keys();
    let upper_public = keys.public().to_text().to_ascii_uppercase();
    let lower_private = keys.private().to_text().to_ascii_lowercase();
    assert_eq!(parse_many(&upper_public).err(), Some(Error::BadKey));
    assert_eq!(parse_many(&lower_private).err(), Some(Error::BadKey));
}

#[test]
fn parse_many_rejects_oversized_file() {
    let mut input = String::new();
    while input.len() <= 64 * 1024 {
        input.push_str("# filler\n");
    }
    assert_eq!(parse_many(&input).err(), Some(Error::BadLength));
    assert_eq!(parse_many_at(&input).err(), Some((0, Error::BadLength)));
}

#[test]
fn parse_many_rejects_oversized_line() {
    let input = format!("#{}\n{}", "a".repeat(4096), keys().public().to_text());
    assert!(input.len() < 64 * 1024);
    assert_eq!(parse_many(&input).err(), Some(Error::BadLength));
    assert_eq!(parse_many_at(&input).err(), Some((1, Error::BadLength)));
}

#[test]
fn parse_many_rejects_empty() {
    for input in ["", "\n\n", "# only a comment\n", "   \n"] {
        assert_eq!(parse_many(input).err(), Some(Error::BadKey), "{input:?}");
        assert_eq!(
            parse_many_at(input).err(),
            Some((0, Error::BadKey)),
            "{input:?}"
        );
    }
}

#[test]
fn parse_many_reports_bad_line() {
    let keys = keys();
    let input = format!(
        "{}\nnot a key\n{}\n",
        keys.public().to_text(),
        keys.private().to_text()
    );
    assert_eq!(parse_many(&input).err(), Some(Error::BadKey));
    assert_eq!(parse_many_at(&input).err(), Some((2, Error::BadKey)));
}

#[cfg(feature = "hybrid-inout")]
mod suite2 {
    use super::*;
    use wcp_core::hybrid;

    fn keys() -> hybrid::KeyPair {
        hybrid::KeyPair::from_ikm(&[0x24; 32]).unwrap()
    }

    #[test]
    fn public_roundtrip() {
        let keys = keys();
        let text = keys.public().to_text();
        assert!(text.starts_with("wcp1"));
        assert_eq!(&hybrid::PublicKey::from_text(&text).unwrap(), keys.public());

        let mut raw = [0u8; hybrid::PUBLIC_LEN];
        let n = hybrid::PublicKey::from_text_into(&text, &mut raw).unwrap();
        assert_eq!(n, hybrid::PUBLIC_LEN);
        assert_eq!(&raw, keys.public().as_bytes());
    }

    #[test]
    fn private_roundtrip() {
        let keys = keys();
        let text = keys.private().to_text();
        assert!(text.starts_with("WCP-SECRET-KEY-1"));
        assert_eq!(
            hybrid::PrivateKey::from_text(&text).unwrap().as_seed(),
            keys.private().as_seed()
        );
        let mut raw = [0u8; hybrid::PRIVATE_SEED_LEN];
        let n = hybrid::PrivateKey::from_text_into(&text, &mut raw).unwrap();
        assert_eq!(n, hybrid::PRIVATE_SEED_LEN);
        raw.fill(0);
    }

    #[test]
    fn secret_text_is_zeroizing() {
        let keys = keys();
        let plain = keys.private().to_text();
        let secret = keys.private().to_text_secret();
        assert_eq!(secret.as_str(), plain);
        let as_str: &str = &secret;
        assert_eq!(as_str, plain);
    }

    #[test]
    fn cross_suite_rejected() {
        let base = keys_1();
        let hybrid = keys();

        // suite-1 text is not a suite-2 key.
        assert_eq!(
            hybrid::PublicKey::from_text(&base.public().to_text()),
            Err(Error::BadLength)
        );
        assert_eq!(
            hybrid::PrivateKey::from_text(&base.private().to_text()).err(),
            Some(Error::BadLength)
        );

        // suite-2 text is not a suite-1 key.
        assert_eq!(
            PublicKey::from_text(&hybrid.public().to_text()),
            Err(Error::BadLength)
        );
        assert_eq!(
            PrivateKey::from_text(&hybrid.private().to_text()).err(),
            Some(Error::BadLength)
        );

        // a suite-2 public text is still not a secret key.
        assert_eq!(
            hybrid::PrivateKey::from_text(&hybrid.public().to_text()).err(),
            Some(Error::BadKey)
        );
    }

    // parse_many handles suite 1 only, so suite-2 lines are an explicit
    // bad-suite error rather than a length error.
    #[test]
    fn parse_many_rejects_suite2() {
        let keys = keys();
        assert_eq!(
            parse_many(&keys.public().to_text()).err(),
            Some(Error::BadSuite)
        );
        assert_eq!(
            parse_many(&keys.private().to_text()).err(),
            Some(Error::BadSuite)
        );
        assert_eq!(
            parse_many_at(&keys.public().to_text()).err(),
            Some((1, Error::BadSuite))
        );
    }

    fn keys_1() -> KeyPair {
        KeyPair::from_ikm(&[0x42; 32]).unwrap()
    }
}
