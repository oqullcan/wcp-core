#![cfg(feature = "armor")]

use wcp_core::Error;
use wcp_core::armor::{armor_into, armor_len, dearmor_into, from_armor, max_decoded_len, to_armor};

const BEGIN: &str = "-----BEGIN WCP ENCRYPTED FILE-----";
const END: &str = "-----END WCP ENCRYPTED FILE-----";

// test-local base64, written from the rfc 4648 description rather than shared
// with the crate, so a self-consistent bug in our pair cannot hide.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn sample(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(37).wrapping_add(11) & 0xff) as u8)
        .collect()
}

fn oracle_val(c: u8) -> u32 {
    match c {
        b'A'..=b'Z' => (c - b'A') as u32,
        b'a'..=b'z' => (c - b'a' + 26) as u32,
        b'0'..=b'9' => (c - b'0' + 52) as u32,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("not base64: {}", c as char),
    }
}

// decode the data lines of an armor block.
fn oracle_decode(data: &str) -> Vec<u8> {
    let chars: Vec<u8> = data.bytes().filter(|&c| c != b'\n').collect();
    assert_eq!(chars.len() % 4, 0, "length is not a multiple of four");
    let mut out = Vec::new();
    for quad in chars.chunks(4) {
        let pad = quad.iter().rev().take_while(|&&c| c == b'=').count();
        assert!(pad <= 2);
        let mut n = 0u32;
        for (i, &c) in quad[..4 - pad].iter().enumerate() {
            n |= oracle_val(c) << (18 - 6 * i as u32);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    out
}

// encode to 64-column data lines, no markers.
fn oracle_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(3).enumerate() {
        if i > 0 && i % 16 == 0 {
            out.push('\n');
        }
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = b0 << 16 | b1 << 8 | b2;
        let mut q = [
            ALPHABET[((n >> 18) & 63) as usize],
            ALPHABET[((n >> 12) & 63) as usize],
            ALPHABET[((n >> 6) & 63) as usize],
            ALPHABET[(n & 63) as usize],
        ];
        match chunk.len() {
            1 => {
                q[2] = b'=';
                q[3] = b'=';
            }
            2 => q[3] = b'=',
            _ => {}
        }
        out.push_str(std::str::from_utf8(&q).unwrap());
    }
    out
}

fn data_lines(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.first().copied(), Some(BEGIN));
    assert_eq!(lines.last().copied(), Some(END));
    lines[1..lines.len() - 1].join("\n")
}

fn armor_block(data: &str) -> String {
    if data.is_empty() {
        format!("{BEGIN}\n{END}\n")
    } else {
        format!("{BEGIN}\n{data}\n{END}\n")
    }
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
fn independent_oracle_agrees() {
    for len in [0, 1, 2, 3, 47, 48, 49, 64, 100, 1000] {
        let bytes = sample(len);
        let text = to_armor(&bytes).unwrap();
        let data = data_lines(&text);
        // the oracle decodes our text and re-encodes to exactly the same lines
        assert_eq!(oracle_decode(&data), bytes, "oracle decode len {len}");
        assert_eq!(oracle_encode(&bytes), data, "oracle encode len {len}");
        // and our decoder accepts the oracle's independent encoding
        assert_eq!(
            from_armor(&armor_block(&data)),
            Ok(bytes),
            "our decode of oracle len {len}"
        );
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
    // so an empty output buffer is enough.
    let long = "A".repeat(1 << 20);
    let text = format!("{BEGIN}\n{long}\n{END}\n");
    let mut out = [];
    assert_eq!(
        dearmor_into(text.as_bytes(), &mut out),
        Err(Error::BadArmor)
    );
}

#[test]
fn overlong_line_is_rejected_before_any_output() {
    // 64 valid columns followed by 1 mib more on the same line. if the decoder
    // decoded as it scanned, the sentinel buffer would have been written.
    // (the bounded scan itself is counted in src/armor.rs::next_line_scan_is_bounded)
    let long = "A".repeat(1 << 20);
    let text = format!("{BEGIN}\n{long}\n{END}\n");
    let mut out = vec![0xAAu8; 48];
    assert_eq!(
        dearmor_into(text.as_bytes(), &mut out),
        Err(Error::BadArmor)
    );
    assert!(out.iter().all(|&b| b == 0xAA));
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

// armored form of tests/data/env.txt `enc`, produced independently with
// coreutils base64 (-w 64), not by this crate.
const FIXED_ARMOR: &str = concat!(
    "-----BEGIN WCP ENCRYPTED FILE-----\n",
    "AQH+zUVuOMlg4jCOw3oRUDoM/QqULIavsVxLW0b5KK68SzSlTfCEEo9vSPqK44zn\n",
    "ZYlTljPUOY5+cQnvV5rBWOp5SJ5aIY5Dz2prxTgnzEopFAZHin+fYfzXB8jfBKy0\n",
    "9cNUkaENAPAj6d+dikKx2jbmRcm5VCkQnO0t7GH4tg/7G6Fui7aVPJzPZosNGiKV\n",
    "DZPsPIWDRiC18dbdymzBPL4lpiUS8rGBaiVCL3Jkr9m0Sm31K6k2501nS52Fc+R4\n",
    "HkwGgXwzKAnh3/isgl6D57Oq5tByKcYc3BM7z2OXEqgP0ixQ8NO/NSDLHKzdWRuZ\n",
    "/Be3rTjBCjio1zp1CNdAmpqnJM2qhZHBta8LG+JcCNRRt244Rji0S5VKfseD8CZd\n",
    "L80csLQrno2LHHu3Ay6Qxo+B8NlCtVtDAheXWTb6Q8kQ7pmIG7X/aswv+oQCU/3x\n",
    "f88mAhj+Mx5OA4ci+FVAGSkYZyd31d6DK9AH3WPD3e9jv4FE1fqHh6XEQBQUZkI2\n",
    "/Af7nOa4bWVujND954npdaxLfR3XU5xFzlBJcafADc0RLa9UrLNODP0HwX4ohViL\n",
    "AqBNoAJYAC4ege96cCanDCPD/mHI993XSkahEewgimz0dbMiN0HewVATyslwHgZz\n",
    "c050NSZoCzSsrwgEFPF4xwm5AfBAKUDYV2bK1vz4uLJbsjHJDg90tDh3G5WGSbAW\n",
    "+KUsaK3dlW+g8XFTFNqoS65DIVPTpqFX0+dU/HBl3ZtJ2y021Kb53VD4180Qvamz\n",
    "+JwT1vcRguV50vDjlkwpQBzfbWO61y1q/iuaqHi8QxOREmME64oXbsMC3BlML90L\n",
    "6MDjhhwciYHLV2yA4nIhbsGeEXO4Y0JWMIPldC9vnPnvdXFiDI35nj/BEksK2y1t\n",
    "YkH7t6Gr8iafVheMLlVRTdpfQlteGA8iE6a8W1MTnkMPZF/u8qtf3H8qRrG340Ho\n",
    "9pAe3Zj69j7Uj1uPzVh9icuOdx0+Owmp+j+0fJtsM0TjWaMqfL4S41DbjZzX0b6C\n",
    "FVAdotGRuZMpMmQGVlylDdP49XdKJR9AQUOhV4yX/KPt/1MxohwHApotx/6Yqx4k\n",
    "pJGk4vzWSeU0PXtcx7x39bb+iESW69fNkMZMBwBT94ApcbaAU1PPhVBHp4X5Pnk2\n",
    "GYOt5mzrD3pE6lHSonO+Kua4HX5SUUJW4ASUX+qrwGyXAPgRzPDJSp6mEFdv+42H\n",
    "Iv/S4/GndVWn8+VtqvmqozM6agXv1rFaRiUzeDretAIaQSfU7HXLia4DyXSIBavc\n",
    "5fL60XeLT6jflL2bAi3QtdJ3JEcSxgqDIrZhNYIZLGaRtTnCTHTWwFAGZWRbdADQ\n",
    "OvfsQqzSy3kR0KjQEAgpxaqCgu21y5bR1hYtgpRJn8h6w/ORBA57y+oQ4OBce+Av\n",
    "gm1bPqHWe7POSGiJiRNi4u1KlhegasWOowoLM5AUgpiD7aASxhhoon0OJ74HJ+x4\n",
    "uui1nQb7xi6mBQ==\n",
    "-----END WCP ENCRYPTED FILE-----\n",
);

fn env_field(key: &str) -> Vec<u8> {
    include_str!("data/env.txt")
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(name, value)| (name == key).then(|| hex::decode(value).unwrap()))
        .unwrap_or_else(|| panic!("missing field {key}"))
}

#[test]
fn fixed_armored_vector() {
    // an independent fixed vector: decode the committed armor and open it with
    // the committed key, so neither our encoder nor our decoder is trusted.
    let env = env_field("enc");
    let got = from_armor(FIXED_ARMOR).unwrap();
    assert_eq!(got, env);

    let sk = wcp_core::PrivateKey::from_seed(&env_field("sk")).unwrap();
    let pt = wcp_core::open(&env_field("info"), &sk, &got, &env_field("aad")).unwrap();
    assert_eq!(pt, env_field("pt"));
}
