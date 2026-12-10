#![cfg(feature = "armor")]

use wcp_core::Error;
use wcp_core::armor::{armor_into, dearmor_into, from_armor, to_armor};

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
    assert_eq!(from_armor(&text).unwrap(), bytes);

    // no-alloc path
    let mut text_buf = vec![0u8; text.len()];
    let n = armor_into(bytes, &mut text_buf).unwrap();
    assert_eq!(&text_buf[..n], text.as_bytes());

    let mut out = vec![0u8; bytes.len()];
    let m = dearmor_into(&text_buf[..n], &mut out).unwrap();
    assert_eq!(&out[..m], bytes);
}

#[test]
fn roundtrip_sizes() {
    for len in [0, 1, 2, 3, 4, 5, 47, 48, 49, 63, 64, 65, 100, 255, 1000] {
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
fn wrong_markers_are_rejected() {
    let text = to_armor(b"payload").unwrap();
    let bad_begin = text.replacen(BEGIN, "-----BEGIN WCP FILE-----", 1);
    assert_eq!(from_armor(&bad_begin), Err(Error::BadKey));
    let bad_end = text.replacen(END, "-----END WCP FILE-----", 1);
    assert_eq!(from_armor(&bad_end), Err(Error::BadKey));
    assert_eq!(from_armor(&format!("{END}\n")), Err(Error::BadKey));
    assert_eq!(from_armor(""), Err(Error::BadKey));
}

#[test]
fn over_long_line_is_rejected() {
    let text = to_armor(&sample(100)).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    lines[1].push('A');
    let bad = lines.join("\n") + "\n";
    assert_eq!(from_armor(&bad), Err(Error::BadKey));
}

#[test]
fn bad_padding_is_rejected() {
    for body in ["A===", "AA=A", "A=AA", "AB==", "AAB=", "AAA==", "AAAA===="] {
        let text = format!("{BEGIN}\n{body}\n{END}\n");
        assert_eq!(from_armor(&text), Err(Error::BadKey), "{body}");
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
        assert_eq!(from_armor(&text), Err(Error::BadKey), "{body}");
    }
}

#[test]
fn embedded_whitespace_is_rejected() {
    for body in ["AAAA AAAA", "AAAA\tAAAA", "AAAA\rAAAA"] {
        let text = format!("{BEGIN}\n{body}\n{END}\n");
        assert_eq!(from_armor(&text), Err(Error::BadKey), "{body:?}");
    }
}

#[test]
fn trailing_data_is_rejected() {
    let text = to_armor(b"payload").unwrap();
    assert_eq!(from_armor(&(text.clone() + "junk\n")), Err(Error::BadKey));
    assert_eq!(from_armor(&(text.clone() + "\n")), Err(Error::BadKey));
    assert_eq!(from_armor(&(text.clone() + " ")), Err(Error::BadKey));
    // a whitespace-only line after END is still trailing data.
    assert_eq!(from_armor(&(text.clone() + "\n   \n")), Err(Error::BadKey));
    assert_eq!(from_armor(&(text + "\r\n")), Err(Error::BadKey));
}

#[test]
fn leading_whitespace_is_rejected() {
    let text = to_armor(b"payload").unwrap();
    // wcp deliberately rejects what age tolerates: pin it.
    for prefix in ["\n", "\n\n", "   \n", "\r\n", " \r\n"] {
        assert_eq!(
            from_armor(&format!("{prefix}{text}")),
            Err(Error::BadKey),
            "{prefix:?}"
        );
    }
}

#[test]
fn whitespace_only_input_is_rejected() {
    for text in ["\n", "   \n", "\r\n"] {
        assert_eq!(from_armor(text), Err(Error::BadKey), "{text:?}");
    }
}

#[test]
fn truncated_end_is_rejected() {
    let text = to_armor(b"payload").unwrap();
    let cut = text.trim_end_matches('\n');
    let without_end = cut.rsplit_once('\n').unwrap().0;
    assert_eq!(from_armor(without_end), Err(Error::BadKey));
    let partial = format!("{}\n{}", without_end, &END[..10]);
    assert_eq!(from_armor(&partial), Err(Error::BadKey));
}

#[test]
fn short_line_must_be_last() {
    let bad = format!("{BEGIN}\nAAAA\nAAAA\n{END}\n");
    assert_eq!(from_armor(&bad), Err(Error::BadKey));

    let full = "A".repeat(64);
    let ok = format!("{BEGIN}\n{full}\nAAAA\n{END}\n");
    assert_eq!(from_armor(&ok).unwrap().len(), 51);
}

#[test]
fn empty_data_line_is_rejected() {
    let text = format!("{BEGIN}\n\n{END}\n");
    assert_eq!(from_armor(&text), Err(Error::BadKey));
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
