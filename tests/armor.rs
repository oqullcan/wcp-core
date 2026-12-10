#![cfg(feature = "armor")]

use wcp_core::Error;
use wcp_core::armor::{armor_into, armor_len, dearmor_into, from_armor, max_decoded_len, to_armor};

const BEGIN: &str = "-----BEGIN WCP ENCRYPTED FILE-----";
const END: &str = "-----END WCP ENCRYPTED FILE-----";

fn sample(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(37).wrapping_add(11) & 0xff) as u8)
        .collect()
}

fn roundtrip(bytes: &[u8]) {
    let text = to_armor(bytes).unwrap();
    assert!(text.starts_with(&format!("{BEGIN}\n")));
    assert!(text.ends_with(&format!("{END}\n")));
    // the sizing helper is exact for the armored form
    assert_eq!(
        text.len(),
        armor_len(bytes.len()),
        "armor_len {}",
        bytes.len()
    );
    // and the decoded bound covers the payload
    assert!(
        max_decoded_len(text.len()) >= bytes.len(),
        "max_decoded_len {}",
        bytes.len()
    );
    assert_eq!(from_armor(&text).unwrap(), bytes);

    // no-alloc path, with an exactly sized buffer
    let mut text_buf = vec![0u8; armor_len(bytes.len())];
    let n = armor_into(bytes, &mut text_buf).unwrap();
    assert_eq!(&text_buf[..n], text.as_bytes());

    let mut out = vec![0u8; bytes.len()];
    let m = dearmor_into(&text_buf[..n], &mut out).unwrap();
    assert_eq!(&out[..m], bytes);
}

#[test]
fn roundtrip_sizes() {
    // exhaustive sweep across every length around the quad and line boundaries
    for len in 0..=300 {
        roundtrip(&sample(len));
    }
    // keep the larger boundary cases
    for len in [1000, 4096, 65536] {
        roundtrip(&sample(len));
    }
}

#[test]
fn envelope_roundtrip() {
    let kp = wcp_core::KeyPair::from_ikm(&[0x42; 32]).unwrap();
    let inf = wcp_core::info(b"app", b"ctx").unwrap();
    let env = wcp_core::seal(&inf, kp.public(), b"payload", b"aad").unwrap();
    let text = to_armor(&env).unwrap();
    assert_eq!(from_armor(&text).unwrap(), env);
}

#[test]
fn lines_are_64_columns_or_less() {
    let text = to_armor(&sample(1000)).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.first().copied(), Some(BEGIN));
    assert_eq!(lines.last().copied(), Some(END));
    for line in &lines[1..lines.len() - 1] {
        assert!(!line.is_empty());
        assert!(line.len() <= 64);
    }
}

#[test]
fn empty_payload() {
    let text = to_armor(b"").unwrap();
    assert_eq!(text, format!("{BEGIN}\n{END}\n"));
    assert_eq!(from_armor(&text).unwrap(), Vec::<u8>::new());
    roundtrip(b"");
}

#[test]
fn crlf_is_accepted() {
    let bytes = sample(100);
    let text = to_armor(&bytes).unwrap();
    let crlf = text.replace('\n', "\r\n");
    assert_eq!(from_armor(&crlf).unwrap(), bytes);
}

#[test]
fn final_newline_is_optional() {
    let bytes = sample(10);
    let text = to_armor(&bytes).unwrap();
    let no_newline = text.trim_end_matches('\n');
    assert_eq!(from_armor(no_newline).unwrap(), bytes);
}

#[test]
fn final_cr_without_newline_is_accepted() {
    // age trims \r on every line, including a last line with no newline.
    let bytes = sample(10);
    let text = to_armor(&bytes).unwrap();
    let no_newline = text.trim_end_matches('\n');
    let cr = format!("{no_newline}\r");
    assert!(cr.ends_with(&format!("{END}\r")));
    assert_eq!(from_armor(&cr).unwrap(), bytes);
}

#[test]
fn mangled_encodings_are_rejected() {
    let text = to_armor(b"payload").unwrap();

    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend_from_slice(text.as_bytes());
    let utf16le: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let utf16be: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
    let trailing_space = text.replacen(BEGIN, &format!("{BEGIN} "), 1);

    let cases: &[(&str, Vec<u8>)] = &[
        ("utf-8 bom", bom),
        ("utf-16le", utf16le),
        ("utf-16be", utf16be),
        ("marker trailing space", trailing_space.into_bytes()),
    ];
    for (name, input) in cases {
        let mut out = [0u8; 32];
        assert_eq!(
            dearmor_into(input, &mut out),
            Err(Error::BadArmor),
            "{name}"
        );
    }
}

#[test]
fn long_line_is_rejected_without_large_output() {
    // a 1 mib data line fails the 64-column rule before any base64 is decoded,
    // so an empty output buffer is enough: the work is bounded by the input.
    let long = "A".repeat(1 << 20);
    let text = format!("{BEGIN}\n{long}\n{END}\n");
    let mut out = [];
    assert_eq!(
        dearmor_into(text.as_bytes(), &mut out),
        Err(Error::BadArmor)
    );
}

#[test]
fn wrong_markers_are_rejected() {
    let text = to_armor(b"payload").unwrap();
    let bad_begin = text.replacen(BEGIN, "-----BEGIN WCP FILE-----", 1);
    assert_eq!(from_armor(&bad_begin), Err(Error::BadArmor));
    let bad_end = text.replacen(END, "-----END WCP FILE-----", 1);
    assert_eq!(from_armor(&bad_end), Err(Error::BadArmor));
    assert_eq!(from_armor(&format!("{END}\n")), Err(Error::BadArmor));
    assert_eq!(from_armor(""), Err(Error::BadArmor));
}

#[test]
fn over_long_line_is_rejected() {
    let text = to_armor(&sample(100)).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    lines[1].push('A');
    let bad = lines.join("\n") + "\n";
    assert_eq!(from_armor(&bad), Err(Error::BadArmor));
}

#[test]
fn bad_padding_is_rejected() {
    for body in ["A===", "AA=A", "A=AA", "AB==", "AAB=", "AAA==", "AAAA===="] {
        let text = format!("{BEGIN}\n{body}\n{END}\n");
        assert_eq!(from_armor(&text), Err(Error::BadArmor), "{body}");
    }

    // canonical padding still decodes
    assert_eq!(
        from_armor(&format!("{BEGIN}\nAA==\n{END}\n")).unwrap(),
        vec![0]
    );
    assert_eq!(
        from_armor(&format!("{BEGIN}\nAAA=\n{END}\n")).unwrap(),
        vec![0, 0]
    );
}

#[test]
fn non_canonical_trailing_bits_are_rejected() {
    // 'B' has non-zero low bits where padding follows
    for body in ["AB==", "AAB="] {
        let text = format!("{BEGIN}\n{body}\n{END}\n");
        assert_eq!(from_armor(&text), Err(Error::BadArmor), "{body}");
    }
}

#[test]
fn embedded_whitespace_is_rejected() {
    for body in ["AAAA AAAA", "AAAA\tAAAA", "AAAA\rAAAA"] {
        let text = format!("{BEGIN}\n{body}\n{END}\n");
        assert_eq!(from_armor(&text), Err(Error::BadArmor), "{body:?}");
    }
}

#[test]
fn trailing_data_is_rejected() {
    let text = to_armor(b"payload").unwrap();
    assert_eq!(from_armor(&(text.clone() + "junk\n")), Err(Error::BadArmor));
    assert_eq!(from_armor(&(text.clone() + "\n")), Err(Error::BadArmor));
    assert_eq!(from_armor(&(text.clone() + " ")), Err(Error::BadArmor));
    // a whitespace-only line after END is still trailing data.
    assert_eq!(
        from_armor(&(text.clone() + "\n   \n")),
        Err(Error::BadArmor)
    );
    assert_eq!(from_armor(&(text + "\r\n")), Err(Error::BadArmor));
}

#[test]
fn leading_whitespace_is_rejected() {
    let text = to_armor(b"payload").unwrap();
    // wcp deliberately rejects what age tolerates: pin it.
    for prefix in ["\n", "\n\n", "   \n", "\r\n", " \r\n"] {
        assert_eq!(
            from_armor(&format!("{prefix}{text}")),
            Err(Error::BadArmor),
            "{prefix:?}"
        );
    }
}

#[test]
fn whitespace_only_input_is_rejected() {
    for text in ["\n", "   \n", "\r\n"] {
        assert_eq!(from_armor(text), Err(Error::BadArmor), "{text:?}");
    }
}

#[test]
fn truncated_end_is_rejected() {
    let text = to_armor(b"payload").unwrap();
    let cut = text.trim_end_matches('\n');
    let without_end = cut.rsplit_once('\n').unwrap().0;
    assert_eq!(from_armor(without_end), Err(Error::BadArmor));
    let partial = format!("{}\n{}", without_end, &END[..10]);
    assert_eq!(from_armor(&partial), Err(Error::BadArmor));
}

#[test]
fn short_line_must_be_last() {
    let bad = format!("{BEGIN}\nAAAA\nAAAA\n{END}\n");
    assert_eq!(from_armor(&bad), Err(Error::BadArmor));

    let full = "A".repeat(64);
    let ok = format!("{BEGIN}\n{full}\nAAAA\n{END}\n");
    assert_eq!(from_armor(&ok).unwrap().len(), 51);
}

#[test]
fn empty_data_line_is_rejected() {
    let text = format!("{BEGIN}\n\n{END}\n");
    assert_eq!(from_armor(&text), Err(Error::BadArmor));
}

#[test]
fn error_zeroes_partial_output() {
    // a full line decodes to 48 bytes, then a non-canonical quad fails.
    let full = "A".repeat(64);
    let text = format!("{BEGIN}\n{full}\nAB==\n{END}\n");
    let mut out = vec![0xAAu8; 64];
    assert_eq!(
        dearmor_into(text.as_bytes(), &mut out),
        Err(Error::BadArmor)
    );
    // the 48 decoded bytes are wiped...
    assert!(out[..48].iter().all(|&b| b == 0));
    // ...and nothing past the written prefix is touched.
    assert!(out[48..].iter().all(|&b| b == 0xAA));
}

#[test]
fn bad_length_zeroes_partial_output() {
    let text = to_armor(&sample(100)).unwrap();
    let mut out = vec![0xAAu8; 2];
    assert_eq!(
        dearmor_into(text.as_bytes(), &mut out),
        Err(Error::BadLength)
    );
    assert_eq!(out, vec![0, 0]);
}

#[test]
fn out_buffer_too_small() {
    let bytes = sample(100);
    let text = to_armor(&bytes).unwrap();

    let mut out = vec![0u8; bytes.len() - 1];
    assert_eq!(
        dearmor_into(text.as_bytes(), &mut out),
        Err(Error::BadLength)
    );

    let mut empty = [];
    assert_eq!(
        dearmor_into(text.as_bytes(), &mut empty),
        Err(Error::BadLength)
    );

    let mut text_out = vec![0u8; text.len() - 1];
    assert_eq!(armor_into(&bytes, &mut text_out), Err(Error::BadLength));

    // exact fit works
    let mut exact = vec![0u8; bytes.len()];
    assert_eq!(dearmor_into(text.as_bytes(), &mut exact), Ok(bytes.len()));
    assert_eq!(exact, bytes);
}
